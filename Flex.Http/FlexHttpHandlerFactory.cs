using System.Net.Security;
using Flex.Http.Internal;

namespace Flex.Http;

/// <summary>
/// Creates the handler pipeline used by <see cref="FlexHttpClient"/> and makes the same configuration available to
/// dependency-injection and <c>IHttpClientFactory</c> scenarios.
/// </summary>
public static class FlexHttpHandlerFactory
{
    /// <summary>
    /// Creates a <see cref="SocketsHttpHandler"/> with the SNI, addressing and TLS behaviour configured, but without
    /// the request-normalization layer. Use this when you need the concrete handler type.
    /// <para>
    /// Note: because this returns the raw handler, per-request HTTP version clamping (and therefore automatic HTTP/3
    /// suppression) is not applied. Use <see cref="CreateHandler"/> when you want those policies enforced.
    /// </para>
    /// </summary>
    public static SocketsHttpHandler CreateSocketsHttpHandler(FlexHttpClientOptions? options = null)
    {
        FlexHttpClientOptions snapshot = Prepare(options);
        return BuildSocketsHttpHandler(snapshot);
    }

    /// <summary>
    /// Creates a complete <see cref="HttpMessageHandler"/> (normalization layer + <see cref="SocketsHttpHandler"/>)
    /// suitable for <c>HttpClient</c>, <c>IHttpClientFactory</c> or
    /// <c>HttpMessageHandlerBuilder.ConfigurePrimaryHttpMessageHandler</c>.
    /// </summary>
    public static HttpMessageHandler CreateHandler(FlexHttpClientOptions? options = null)
    {
        FlexHttpClientOptions snapshot = Prepare(options);
        return new FlexRequestNormalizingHandler(snapshot, BuildSocketsHttpHandler(snapshot));
    }

    internal static FlexHttpClientOptions Prepare(FlexHttpClientOptions? options)
    {
        FlexHttpClientOptions snapshot = (options ?? new FlexHttpClientOptions()).Clone();

        // Several derived views (the exposed options and the runtime options) share this instance. Materialize it once
        // so that an explicit "Statistics = null" cannot leave the live counters and the public accessor detached.
        snapshot.Statistics ??= new FlexClientStatistics();

        snapshot.Validate();
        ApplyProtocolWarnings(snapshot);

        // ApplyProtocolWarnings may have auto-disabled HTTP/3. An exact default version of 3.0 would then fail on every
        // request, so surface the contradiction now that the final HTTP/3 flag is known.
        if (!snapshot.Protocols.EnableHttp3 &&
            snapshot.Protocols.DefaultVersionPolicy == HttpVersionPolicy.RequestVersionExact &&
            snapshot.Protocols.DefaultRequestVersion.Major >= 3)
        {
            throw new InvalidOperationException(
                $"{nameof(FlexProtocolOptions.DefaultRequestVersion)} is HTTP/3 with " +
                $"{nameof(HttpVersionPolicy.RequestVersionExact)}, but HTTP/3 is disabled for this client " +
                $"(custom SNI or pinned addressing requires the connect callback). Enable " +
                $"{nameof(FlexProtocolOptions.AllowHttp3WithCustomSni)} to force it, change the default version, or " +
                "relax the version policy.");
        }

        return snapshot;
    }

    internal static SocketsHttpHandler BuildSocketsHttpHandler(FlexHttpClientOptions options)
    {
        var connector = new FlexConnector(options);

        var handler = new SocketsHttpHandler
        {
            ConnectCallback = connector.ConnectAsync,
            UseCookies = options.UseCookies,
            AutomaticDecompression = options.AutomaticDecompression,
            UseProxy = options.UseProxy,
            Proxy = options.Proxy,
            Credentials = options.Credentials,
            DefaultProxyCredentials = options.ProxyCredentials,
            AllowAutoRedirect = options.AllowAutoRedirect,
            MaxAutomaticRedirections = options.MaxAutomaticRedirections,
            MaxConnectionsPerServer = options.MaxConnectionsPerServer,
            ConnectTimeout = options.ConnectTimeout,
            PooledConnectionLifetime = options.PooledConnectionLifetime,
            PooledConnectionIdleTimeout = options.PooledConnectionIdleTimeout,
            PreAuthenticate = options.PreAuthenticate,
            MaxResponseHeadersLength = options.MaxResponseHeadersLength,
            EnableMultipleHttp2Connections = options.EnableMultipleHttp2Connections,
            KeepAlivePingDelay = options.KeepAlivePingDelay,
            KeepAlivePingTimeout = options.KeepAlivePingTimeout,
            KeepAlivePingPolicy = options.KeepAlivePingPolicy,
        };

        if (options.CookieContainer is not null)
        {
            handler.CookieContainer = options.CookieContainer;
        }

        // The connect callback performs TLS for direct connections. These options remain relevant for TLS to an
        // HTTPS proxy and for the QUIC path, which the runtime establishes itself.
        SslClientAuthenticationOptions ssl = handler.SslOptions;
        ssl.EnabledSslProtocols = TlsVersionMapper.ToSslProtocols(
            options.Tls.Versions,
            options.Tls.ExtraSslProtocols);
        ssl.CipherSuitesPolicy = TlsCipherCatalog.CreatePolicy(options.Tls);
        ssl.ClientCertificates = options.Tls.ClientCertificates;
        ssl.CertificateRevocationCheckMode = options.Tls.RevocationCheck;
        ssl.AllowTlsResume = options.Tls.AllowTlsResumption;

        // The connect callback owns TLS for direct connections, so this callback never sees them. It matters for the
        // two TLS paths the runtime still owns: an HTTPS proxy tunnel and HTTP/3. Both authenticate against the server
        // name the runtime chose, so the platform's own name-mismatch bit is authoritative there. For the common
        // default configuration the handler is left untouched so it keeps exact stock HttpClient behaviour.
        if (FlexCertValidator.RequiresRuntimeCallback(options.Tls))
        {
            ssl.RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
                FlexCertValidator.ValidateRuntimeOwned(options.Tls, certificate, chain, errors);
        }

        options.ConfigureHandler?.Invoke(handler);

        return handler;
    }

    private static void ApplyProtocolWarnings(FlexHttpClientOptions options)
    {
        if (options.Tls.Mode == SniMode.Decoy)
        {
            options.RaiseWarning(
                FlexWarningKind.DecoySniInUse,
                $"Decoy SNI '{options.Tls.DecoySni}' will be sent; server certificates are still validated against " +
                "the real request host name.");
        }

        if (options.Tls.Validation.Mode == CertValidationMode.SystemAndHostNameOrDecoy)
        {
            options.RaiseWarning(
                FlexWarningKind.DecoyNameAcceptedForCertificate,
                $"Certificates matching the decoy name '{options.Tls.DecoySni}' are accepted in addition to the real " +
                "host name. This is weaker than the default host-name check; use it only when the server is expected " +
                "to present a decoy-only certificate.");
        }

        if (options.Tls.Validation.Mode == CertValidationMode.ValidityOnly)
        {
            options.RaiseWarning(
                FlexWarningKind.CertificateTrustBypassed,
                "Any certificate within its validity period is accepted: the trust chain and host name are not " +
                "checked. Use this only when the transport is protected another way.");
        }

        bool requiresConnectCallback = options.Address.IsCustom || options.Tls.Mode != SniMode.MatchHost;
        if (!requiresConnectCallback || !options.Protocols.EnableHttp3)
        {
            return;
        }

        if (options.Protocols.AllowHttp3WithCustomSni)
        {
            options.RaiseWarning(
                FlexWarningKind.Http3SniLeak,
                "HTTP/3 was forced on while custom SNI or pinned addressing is configured. The runtime opens QUIC " +
                "connections with the real URI host name and does not use ConnectCallback, so the real SNI will leak " +
                "and pinned addresses are ignored.");
        }
        else
        {
            options.Protocols.EnableHttp3 = false;
            options.RaiseWarning(
                FlexWarningKind.Http3DisabledByPolicy,
                "HTTP/3 was disabled because custom SNI or pinned addressing requires the connect callback. Set " +
                "AllowHttp3WithCustomSni to force it on, accepting that the real SNI will be exposed.");
        }
    }
}
