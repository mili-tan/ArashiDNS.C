using System.Net;
using System.Net.Sockets;

namespace Flex.Http.Internal;

/// <summary>
/// The <see cref="SocketsHttpHandler.ConnectCallback"/> implementation. It owns TCP dialing (including DNS bypass)
/// and, for direct HTTPS connections, the TLS handshake so that SNI can be fully controlled.
/// </summary>
internal sealed class FlexConnector
{
    private readonly FlexHttpClientOptions _options;
    private readonly FlexTlsHandshaker _tls;
    private int _proxyWarningRaised;

    public FlexConnector(FlexHttpClientOptions options)
    {
        _options = options;
        _tls = new FlexTlsHandshaker(options);
    }

    public async ValueTask<Stream> ConnectAsync(
        SocketsHttpConnectionContext context,
        CancellationToken cancellationToken)
    {
        HttpRequestMessage request = context.InitialRequestMessage;
        Uri uri = request.RequestUri
            ?? throw new InvalidOperationException("The initial request has no absolute request URI.");

        DnsEndPoint endPoint = context.DnsEndPoint;

        // Two cases mean the runtime owns the connection to a proxy rather than the origin:
        //  1. The runtime's own CONNECT tunnel request, whose URI is the proxy (pinned addresses must not apply).
        //  2. A request the runtime will route through a proxy (explicit or environment default), identified with the
        //     same per-request proxy/bypass rule the runtime uses.
        bool isDirect = request.Method != HttpMethod.Connect && !WouldUseProxy(uri);

        Socket socket = isDirect
            ? await DialDirectAsync(uri, cancellationToken).ConfigureAwait(false)
            : await DialSystemAsync(endPoint.Host, endPoint.Port, cancellationToken).ConfigureAwait(false);

        var networkStream = new NetworkStream(socket, ownsSocket: true);

        if (!isDirect)
        {
            // A CONNECT tunnel always exists to carry TLS (HTTPS or secure WebSocket) to the origin, so it counts as
            // a secure target even though the CONNECT request URI is the proxy itself.
            bool secureTarget =
                request.Method == HttpMethod.Connect ||
                string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
            WarnProxyLimitation(secureTarget);
            return networkStream;
        }

        if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return networkStream;
        }

        // Returning an authenticated SslStream makes HttpConnectionPool skip its own TLS setup, which is what gives
        // us full control over SNI while still keeping HTTP/1.1 and HTTP/2 support (the pool inspects ALPN).
        try
        {
            string serverName = HttpHost.GetServerName(request);
            return await _tls.HandshakeAsync(networkStream, socket, request, serverName, cancellationToken)
                .ConfigureAwait(false);
        }
        catch
        {
            await networkStream.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Mirrors <c>HttpConnectionPoolManager.SendAsync</c>: decide whether the runtime will route this request through
    /// a proxy. The runtime resolves the proxy per request (including bypass rules and an environment/default proxy
    /// when <see cref="FlexHttpClientOptions.Proxy"/> is null), so the connector must use the same rule to know whether
    /// the runtime or this library owns the target TLS handshake.
    /// </summary>
    private bool WouldUseProxy(Uri uri)
    {
        if (!_options.UseProxy)
        {
            return false;
        }

        try
        {
            IWebProxy? proxy = _options.Proxy ?? HttpClient.DefaultProxy;
            if (proxy is null || proxy.IsBypassed(uri))
            {
                return false;
            }

            // A null result, or the URI itself (no proxy), means "connect directly".
            Uri? proxyUri = proxy.GetProxy(uri);
            return proxyUri is not null &&
                   !string.Equals(proxyUri.AbsoluteUri, uri.AbsoluteUri, StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            // The runtime tolerates a throwing IWebProxy (it treats it as "no proxy"), and DefaultProxy resolution can
            // also fail in constrained environments. Fall back to the direct path.
            return false;
        }
    }

    private void WarnProxyLimitation(bool secureTarget)
    {
        // The limitation only matters for an HTTPS target whose TLS options this library cannot apply through the
        // proxy. For plaintext HTTP there is no SNI to control and no pinned-address effect on the target.
        bool sniControlled = _options.Tls.Mode != SniMode.MatchHost;
        bool addressPinned = _options.Address.IsCustom;

        if (!secureTarget || (!sniControlled && !addressPinned))
        {
            return;
        }

        if (Interlocked.Exchange(ref _proxyWarningRaised, 1) != 0)
        {
            return;
        }

        _options.RaiseWarning(
            FlexWarningKind.ProxyBypassesSniControl,
            "A proxy connection was used for an HTTPS target. The runtime performs the target TLS handshake through " +
            "the proxy itself, so SNI suppression/decoy and pinned target addresses are not applied to this " +
            "connection. Disable the proxy (UseProxy = false) if full control is required.");
    }

    private async ValueTask<Socket> DialDirectAsync(Uri uri, CancellationToken cancellationToken)
    {
        FlexAddressOptions address = _options.Address;
        FlexClientStatistics? statistics = _options.Statistics;

        IReadOnlyList<IPAddress> addresses;
        bool usedConfiguredAddresses = false;

        if (address.ResolveAsync is { } resolver)
        {
            addresses = await resolver(uri.IdnHost, cancellationToken).ConfigureAwait(false);
        }
        else if (address.FixedAddresses is { Count: > 0 } fixedAddresses)
        {
            statistics?.OnDnsBypassed();
            addresses = fixedAddresses;
            usedConfiguredAddresses = true;
        }
        else
        {
            addresses = await ResolveSystemAsync(uri.IdnHost, statistics, cancellationToken).ConfigureAwait(false);
        }

        if (addresses.Count == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        try
        {
            return await FlexDialer.DialAsync(addresses, uri.Port, address, statistics, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch when (usedConfiguredAddresses)
        {
            if (!address.AllowSystemDnsFallback ||
                IPAddress.TryParse(uri.IdnHost, out _) ||
                address.ResolveAsync is not null)
            {
                throw;
            }

            IReadOnlyList<IPAddress> fallback =
                await ResolveSystemAsync(uri.IdnHost, statistics, cancellationToken).ConfigureAwait(false);

            return await FlexDialer.DialAsync(fallback, uri.Port, address, statistics, cancellationToken)
                .ConfigureAwait(false);
        }
    }

    private static async ValueTask<Socket> DialSystemAsync(
        string host,
        int port,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<IPAddress> addresses;
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            addresses = [literal];
        }
        else
        {
            addresses = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
        }

        if (addresses.Count == 0)
        {
            throw new SocketException((int)SocketError.HostNotFound);
        }

        return await FlexDialer.DialAsync(
            addresses,
            port,
            new FlexAddressOptions(),
            statistics: null,
            cancellationToken).ConfigureAwait(false);
    }

    private static async ValueTask<IReadOnlyList<IPAddress>> ResolveSystemAsync(
        string host,
        FlexClientStatistics? statistics,
        CancellationToken cancellationToken)
    {
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            return [literal];
        }

        statistics?.OnDnsLookup();
        return await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
    }
}
