using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Extensions.Logging;

namespace Flex.Http;

/// <summary>
/// Warnings emitted by the client when a configuration cannot be applied exactly as requested.
/// </summary>
public enum FlexWarningKind
{
    /// <summary>
    /// HTTP/3 was forcibly enabled while a suppressed or decoy SNI is configured. The QUIC connection will use the
    /// real host name as SNI, leaking it.
    /// </summary>
    Http3SniLeak = 0,

    /// <summary>HTTP/3 was disabled because custom SNI or addressing requires the connect callback.</summary>
    Http3DisabledByPolicy = 1,

    /// <summary>A decoy SNI was configured, so the system host name check cannot rely on the SNI value.</summary>
    DecoySniInUse = 2,

    /// <summary>
    /// A proxy connection is in use. The runtime establishes the target TLS tunnel itself, so suppressed/decoy SNI
    /// and pinned target addresses cannot be applied on that connection.
    /// </summary>
    ProxyBypassesSniControl = 3,

    /// <summary>
    /// <see cref="CertValidationMode.SystemAndHostNameOrDecoy"/> is active. Certificates valid only for the decoy
    /// name will be accepted, which is weaker than the default host-name check.
    /// </summary>
    DecoyNameAcceptedForCertificate = 4,

    /// <summary>
    /// <see cref="CertValidationMode.ValidityOnly"/> is active. Any certificate within its validity period is accepted
    /// regardless of trust chain and host name.
    /// </summary>
    CertificateTrustBypassed = 5,
}

/// <summary>
/// A warning raised by the client.
/// </summary>
public sealed class FlexWarning
{
    internal FlexWarning(FlexWarningKind kind, string message)
    {
        Kind = kind;
        Message = message;
    }

    /// <summary>Warning category.</summary>
    public FlexWarningKind Kind { get; }

    /// <summary>Human readable explanation.</summary>
    public string Message { get; }
}

/// <summary>
/// Information about an established TLS connection, exposed for diagnostics.
/// </summary>
public sealed class FlexConnectionInfo
{
    internal FlexConnectionInfo(
        string requestHost,
        IPEndPoint? remoteEndPoint,
        string sni,
        SslProtocols sslProtocol,
        TlsCipherSuite cipherSuite,
        string alpn,
        byte[]? remoteCertificateRaw,
        string? remoteCertificateSubject,
        TimeSpan handshakeDuration)
    {
        RequestHost = requestHost;
        RemoteEndPoint = remoteEndPoint;
        Sni = sni;
        SslProtocol = sslProtocol;
        CipherSuite = cipherSuite;
        Alpn = alpn;
        _remoteCertificateRaw = remoteCertificateRaw;
        RemoteCertificateSubject = remoteCertificateSubject;
        HandshakeDuration = handshakeDuration;
    }

    private readonly byte[]? _remoteCertificateRaw;

    /// <summary>The host name the certificate was validated against.</summary>
    public string RequestHost { get; }

    /// <summary>Remote IP and port the socket connected to.</summary>
    public IPEndPoint? RemoteEndPoint { get; }

    /// <summary>The SNI value that was sent, or an empty string when SNI was suppressed.</summary>
    public string Sni { get; }

    /// <summary>Negotiated TLS protocol version.</summary>
    public SslProtocols SslProtocol { get; }

    /// <summary>Negotiated cipher suite.</summary>
    public TlsCipherSuite CipherSuite { get; }

    /// <summary>Negotiated ALPN protocol id, or an empty string when ALPN is not in use.</summary>
    public string Alpn { get; }

    /// <summary>
    /// The server certificate Common Name / Subject for diagnostics, or <see langword="null"/> when the server did
    /// not present one.
    /// </summary>
    public string? RemoteCertificateSubject { get; }

    /// <summary>
    /// A fresh certificate object for the server certificate, created on demand from the bytes captured during the
    /// handshake. The caller owns (and should dispose) it. Returns <see langword="null"/> when no certificate was
    /// presented.
    /// </summary>
    public X509Certificate2? GetRemoteCertificate()
        => _remoteCertificateRaw is null
            ? null
            : X509CertificateLoader.LoadCertificate(_remoteCertificateRaw);

    /// <summary>How long the TLS handshake took.</summary>
    public TimeSpan HandshakeDuration { get; }

    /// <inheritdoc />
    public override string ToString()
        => $"{RequestHost} -> {RemoteEndPoint} sni='{Sni}' {SslProtocol} {CipherSuite} alpn='{Alpn}' in {HandshakeDuration.TotalMilliseconds:F0}ms";
}

/// <summary>
/// Counters describing connection behaviour. All values are monotonic and safe to read from any thread.
/// </summary>
public sealed class FlexClientStatistics
{
    private long _connectionsAttempted;
    private long _connectionsEstablished;
    private long _tlsHandshakes;
    private long _dnsLookups;
    private long _dnsBypassed;

    /// <summary>TCP connection attempts started.</summary>
    public long ConnectionsAttempted => Interlocked.Read(ref _connectionsAttempted);

    /// <summary>TCP connections successfully established (whether or not TLS followed).</summary>
    public long ConnectionsEstablished => Interlocked.Read(ref _connectionsEstablished);

    /// <summary>TLS handshakes performed by this client.</summary>
    public long TlsHandshakes => Interlocked.Read(ref _tlsHandshakes);

    /// <summary>System DNS lookups performed.</summary>
    public long DnsLookups => Interlocked.Read(ref _dnsLookups);

    /// <summary>Connections where DNS resolution was skipped because addresses were configured.</summary>
    public long DnsBypassed => Interlocked.Read(ref _dnsBypassed);

    internal void OnAttempt() => Interlocked.Increment(ref _connectionsAttempted);
    internal void OnEstablished() => Interlocked.Increment(ref _connectionsEstablished);
    internal void OnHandshake() => Interlocked.Increment(ref _tlsHandshakes);
    internal void OnDnsLookup() => Interlocked.Increment(ref _dnsLookups);
    internal void OnDnsBypassed() => Interlocked.Increment(ref _dnsBypassed);
}

/// <summary>
/// Top level options object for <see cref="FlexHttpClient"/>.
/// </summary>
public sealed class FlexHttpClientOptions
{
    private string? _hostHeaderOverride;

    /// <summary>How TCP endpoints are resolved and connected.</summary>
    public FlexAddressOptions Address { get; set; } = new();

    /// <summary>TLS configuration.</summary>
    public FlexTlsOptions Tls { get; set; } = new();

    /// <summary>HTTP protocol configuration.</summary>
    public FlexProtocolOptions Protocols { get; set; } = new();

    /// <summary>
    /// Forces the value of the <c>Host</c> header (without the port). Useful when the request URI must contain an IP
    /// address but the server expects a specific host name.
    /// </summary>
    public string? HostHeaderOverride
    {
        get => _hostHeaderOverride;
        set
        {
            if (value is not null && IPAddress.TryParse(value, out _))
            {
                // IP literals are legal in a Host header, but they are never legal in SNI, so this stays allowed.
                _hostHeaderOverride = value;
                return;
            }

            if (value is not null && Uri.CheckHostName(value) != UriHostNameType.Dns)
            {
                throw new ArgumentException($"'{value}' is not a valid host name.", nameof(HostHeaderOverride));
            }

            _hostHeaderOverride = value;
        }
    }

    /// <summary>Whether to use a cookie container. Mirrors <see cref="System.Net.Http.HttpClientHandler.UseCookies"/>.</summary>
    public bool UseCookies { get; set; } = true;

    /// <summary>Cookie container to use. Mirrors <see cref="System.Net.Http.HttpClientHandler.CookieContainer"/>.</summary>
    public CookieContainer? CookieContainer { get; set; }

    /// <summary>Automatic decompression. Mirrors <see cref="System.Net.Http.HttpClientHandler.AutomaticDecompression"/>.</summary>
    public DecompressionMethods AutomaticDecompression { get; set; } = DecompressionMethods.None;

    /// <summary>Proxy to use. Mirrors <see cref="System.Net.Http.HttpClientHandler.Proxy"/>.</summary>
    public IWebProxy? Proxy { get; set; }

    /// <summary>Whether to use a proxy. Mirrors <see cref="System.Net.Http.HttpClientHandler.UseProxy"/>.</summary>
    public bool UseProxy { get; set; } = true;

    /// <summary>Credentials for the final server. Mirrors <see cref="System.Net.Http.HttpClientHandler.Credentials"/>.</summary>
    public ICredentials? Credentials { get; set; }

    /// <summary>Credentials for the proxy.</summary>
    public ICredentials? ProxyCredentials { get; set; }

    /// <summary>Follow redirects automatically.</summary>
    public bool AllowAutoRedirect { get; set; } = true;

    /// <summary>Maximum number of automatic redirects.</summary>
    public int MaxAutomaticRedirections { get; set; } = 50;

    /// <summary>Maximum number of concurrent connections per server.</summary>
    public int MaxConnectionsPerServer { get; set; } = int.MaxValue;

    /// <summary>Connect timeout, applied to the whole TCP connect (including staggered attempts).</summary>
    public TimeSpan ConnectTimeout { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Maximum lifetime of a pooled connection.</summary>
    public TimeSpan PooledConnectionLifetime { get; set; } = Timeout.InfiniteTimeSpan;

    /// <summary>Idle timeout of a pooled connection.</summary>
    public TimeSpan PooledConnectionIdleTimeout { get; set; } = TimeSpan.FromMinutes(2);

    /// <summary>Send authentication headers pre-emptively. Mirrors <c>SocketsHttpHandler.PreAuthenticate</c>.</summary>
    public bool PreAuthenticate { get; set; }

    /// <summary>Maximum response header size in kilobytes. Mirrors <c>SocketsHttpHandler.MaxResponseHeadersLength</c>.</summary>
    public int MaxResponseHeadersLength { get; set; } = 64;

    /// <summary>Allows more than one HTTP/2 connection per server. Mirrors the handler property of the same name.</summary>
    public bool EnableMultipleHttp2Connections { get; set; }

    /// <summary>Delay between keep-alive pings on idle HTTP/2 connections.</summary>
    public TimeSpan KeepAlivePingDelay { get; set; } = Timeout.InfiniteTimeSpan;

    /// <summary>Timeout after which a connection without a ping response is closed.</summary>
    public TimeSpan KeepAlivePingTimeout { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>When to send keep-alive pings on HTTP/2 connections.</summary>
    public HttpKeepAlivePingPolicy KeepAlivePingPolicy { get; set; } = HttpKeepAlivePingPolicy.WithActiveRequests;

    /// <summary>
    /// Escape hatch invoked with the fully configured <see cref="SocketsHttpHandler"/> right before it is returned.
    /// Use it for settings this options object does not expose.
    /// <para>
    /// Do not overwrite <c>ConnectCallback</c> or <c>SslOptions.TargetHost</c>: they are what make SNI control work.
    /// </para>
    /// </summary>
    public Action<SocketsHttpHandler>? ConfigureHandler { get; set; }

    /// <summary>Invoked after every successful TLS handshake.</summary>
    public Action<FlexConnectionInfo>? OnConnectionEstablished { get; set; }

    /// <summary>Invoked whenever the client has to deviate from the requested configuration.</summary>
    public Action<FlexWarning>? OnWarning { get; set; }

    /// <summary>Optional logger used in addition to <see cref="OnWarning"/>.</summary>
    public ILogger? Logger { get; set; }

    /// <summary>
    /// Optional consumer of live statistics. Defaults to a new instance; cloning options keeps the same instance so
    /// that several clients can be observed together.
    /// </summary>
    public FlexClientStatistics? Statistics { get; set; } = new();

    internal void Validate()
    {
        Address.Validate();
        Tls.Validate();
        Protocols.Validate();

        if (MaxAutomaticRedirections < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxAutomaticRedirections), MaxAutomaticRedirections, "Must be non-negative.");
        }

        if (MaxConnectionsPerServer <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxConnectionsPerServer), MaxConnectionsPerServer, "Must be positive.");
        }

        if (MaxResponseHeadersLength <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxResponseHeadersLength), MaxResponseHeadersLength, "Must be positive.");
        }

        if (KeepAlivePingTimeout <= TimeSpan.Zero && KeepAlivePingTimeout != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(KeepAlivePingTimeout), KeepAlivePingTimeout, "Must be positive or infinite.");
        }

        if (ConnectTimeout <= TimeSpan.Zero && ConnectTimeout != Timeout.InfiniteTimeSpan)
        {
            throw new ArgumentOutOfRangeException(nameof(ConnectTimeout), ConnectTimeout, "Must be positive or infinite.");
        }
    }

    internal void RaiseConnectionEstablished(FlexConnectionInfo info)
        => OnConnectionEstablished?.Invoke(info);

    internal void RaiseWarning(FlexWarningKind kind, string message)
    {
        OnWarning?.Invoke(new FlexWarning(kind, message));
        Logger?.LogWarning("NoSni.Http {WarningKind}: {Message}", kind, message);
    }

    internal FlexHttpClientOptions Clone()
    {
        return new FlexHttpClientOptions
        {
            Address = new FlexAddressOptions
            {
                FixedAddresses = Address.FixedAddresses is null ? null : [.. Address.FixedAddresses],
                ResolveAsync = Address.ResolveAsync,
                FamilyPreference = Address.FamilyPreference,
                HappyEyeballsDelayMs = Address.HappyEyeballsDelayMs,
                AllowSystemDnsFallback = Address.AllowSystemDnsFallback,
            },
            Tls = new FlexTlsOptions
            {
                Mode = Tls.Mode,
                DecoySni = Tls.DecoySni,
                Versions = Tls.Versions,
                AllowLegacyProtocols = Tls.AllowLegacyProtocols,
                ExtraSslProtocols = Tls.ExtraSslProtocols,
                CipherSuites = Tls.CipherSuites is null ? null : [.. Tls.CipherSuites],
                Preset = Tls.Preset,
                Validation = new FlexCertValidation
                {
                    Mode = Tls.Validation.Mode,
                    PinnedThumbprint = Tls.Validation.PinnedThumbprint,
                    CustomTrustRoots = Tls.Validation.CustomTrustRoots,
                    CustomCallback = Tls.Validation.CustomCallback,
                },
                ClientCertificates = Tls.ClientCertificates,
                RevocationCheck = Tls.RevocationCheck,
                AllowTlsResumption = Tls.AllowTlsResumption,
            },
            Protocols = new FlexProtocolOptions
            {
                MaxHttpVersion = Protocols.MaxHttpVersion,
                EnableHttp3 = Protocols.EnableHttp3,
                AllowHttp3WithCustomSni = Protocols.AllowHttp3WithCustomSni,
                DefaultRequestVersion = Protocols.DefaultRequestVersion,
                DefaultVersionPolicy = Protocols.DefaultVersionPolicy,
            },
            HostHeaderOverride = HostHeaderOverride,
            UseCookies = UseCookies,
            CookieContainer = CookieContainer,
            AutomaticDecompression = AutomaticDecompression,
            Proxy = Proxy,
            UseProxy = UseProxy,
            Credentials = Credentials,
            ProxyCredentials = ProxyCredentials,
            AllowAutoRedirect = AllowAutoRedirect,
            MaxAutomaticRedirections = MaxAutomaticRedirections,
            MaxConnectionsPerServer = MaxConnectionsPerServer,
            ConnectTimeout = ConnectTimeout,
            PooledConnectionLifetime = PooledConnectionLifetime,
            PooledConnectionIdleTimeout = PooledConnectionIdleTimeout,
            PreAuthenticate = PreAuthenticate,
            MaxResponseHeadersLength = MaxResponseHeadersLength,
            EnableMultipleHttp2Connections = EnableMultipleHttp2Connections,
            KeepAlivePingDelay = KeepAlivePingDelay,
            KeepAlivePingTimeout = KeepAlivePingTimeout,
            KeepAlivePingPolicy = KeepAlivePingPolicy,
            ConfigureHandler = ConfigureHandler,
            OnConnectionEstablished = OnConnectionEstablished,
            OnWarning = OnWarning,
            Logger = Logger,
            Statistics = Statistics,
        };
    }
}
