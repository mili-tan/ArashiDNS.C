using System.Net;
using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Flex.Http.Internal;

namespace Flex.Http;

/// <summary>
/// How the TCP endpoints for a request are chosen. The main scenario this enables is skipping DNS resolution and
/// connecting to a pre-known IP address while still sending the real <c>Host</c> header.
/// </summary>
public sealed class FlexAddressOptions
{
    /// <summary>
    /// Pre-resolved addresses to connect to. When set, DNS is never consulted for the request host
    /// (unless <see cref="AllowSystemDnsFallback"/> is enabled). Cannot be combined with <see cref="ResolveAsync"/>.
    /// </summary>
    public IReadOnlyList<IPAddress>? FixedAddresses { get; set; }

    /// <summary>
    /// Custom resolver. Enables round-robin load balancing or live re-resolution. Cannot be combined with
    /// <see cref="FixedAddresses"/>.
    /// </summary>
    public Func<string, CancellationToken, ValueTask<IReadOnlyList<IPAddress>>>? ResolveAsync { get; set; }

    /// <summary>
    /// Address family ordering used when multiple addresses are available.
    /// </summary>
    public AddressFamilyPreference FamilyPreference { get; set; } = AddressFamilyPreference.PreferIPv6;

    /// <summary>
    /// Delay in milliseconds between staggered connection attempts (RFC 8305 Happy Eyeballs).
    /// Set to <see cref="Timeout.Infinite"/> to disable staggering and try sequentially.
    /// </summary>
    public int HappyEyeballsDelayMs { get; set; } = 250;

    /// <summary>
    /// When <see langword="true"/>, the system resolver is used only if every explicitly configured address fails.
    /// Defaults to <see langword="false"/>: a configured address list is treated as exhaustive.
    /// </summary>
    public bool AllowSystemDnsFallback { get; set; }

    /// <summary>True when any custom addressing behaviour is configured.</summary>
    public bool IsCustom => FixedAddresses is { Count: > 0 } || ResolveAsync is not null;

    internal void Validate()
    {
        if (FixedAddresses is { Count: 0 })
        {
            throw new ArgumentException($"{nameof(FixedAddresses)} was set to an empty collection.", nameof(FixedAddresses));
        }

        if (FixedAddresses is not null && ResolveAsync is not null)
        {
            throw new InvalidOperationException(
                $"{nameof(FixedAddresses)} and {nameof(ResolveAsync)} are mutually exclusive.");
        }

        if (HappyEyeballsDelayMs < 0 && HappyEyeballsDelayMs != Timeout.Infinite)
        {
            throw new ArgumentOutOfRangeException(nameof(HappyEyeballsDelayMs), HappyEyeballsDelayMs,
                "Must be non-negative or Timeout.Infinite.");
        }
    }
}

/// <summary>
/// Server certificate validation policy.
/// </summary>
public sealed class FlexCertValidation
{
    /// <summary>
    /// Validation mode. Defaults to <see cref="CertValidationMode.SystemAndHostName"/>, which is safe even when
    /// SNI is suppressed or replaced.
    /// </summary>
    public CertValidationMode Mode { get; set; } = CertValidationMode.SystemAndHostName;

    /// <summary>
    /// Expected certificate thumbprint (hex, no separators or with colons) when <see cref="Mode"/> is
    /// <see cref="CertValidationMode.Pinned"/>.
    /// </summary>
    public string? PinnedThumbprint { get; set; }

    /// <summary>
    /// Additional roots to trust in addition to the operating system store.
    /// </summary>
    public X509Certificate2Collection? CustomTrustRoots { get; set; }

    /// <summary>
    /// Escape hatch: when set, this callback decides the outcome and <see cref="Mode"/> is ignored.
    /// The <c>sslPolicyErrors</c> value has already had spurious host-name mismatches removed, so a return of
    /// <see langword="true"/> still means "the chain was checked against the caller's trust settings".
    /// </summary>
    public Func<X509Certificate2?, X509Chain?, SslPolicyErrors, bool>? CustomCallback { get; set; }

    internal void Validate()
    {
        if (Mode == CertValidationMode.Pinned && string.IsNullOrWhiteSpace(PinnedThumbprint))
        {
            throw new ArgumentException(
                $"{nameof(PinnedThumbprint)} is required when {nameof(Mode)} is {nameof(CertValidationMode.Pinned)}.",
                nameof(PinnedThumbprint));
        }

        if (!Enum.IsDefined(Mode))
        {
            throw new ArgumentOutOfRangeException(nameof(Mode), Mode, "Unknown validation mode.");
        }
    }
}

/// <summary>
/// TLS handshake configuration.
/// </summary>
public sealed class FlexTlsOptions
{
    /// <summary>SNI behaviour. Defaults to <see cref="SniMode.MatchHost"/>.</summary>
    public SniMode Mode { get; set; } = SniMode.MatchHost;

    /// <summary>
    /// The decoy host name sent as SNI when <see cref="Mode"/> is <see cref="SniMode.Decoy"/>.
    /// Must be a valid DNS name, not an IP literal.
    /// </summary>
    public string? DecoySni { get; set; }

    /// <summary>TLS protocol versions to offer. Defaults to the OS default.</summary>
    public TlsVersions Versions { get; set; } = TlsVersions.SystemDefault;

    /// <summary>
    /// Opt in to TLS 1.0 / 1.1. They are never offered unless this is enabled and requested through the raw
    /// <see cref="ExtraSslProtocols"/> property.
    /// </summary>
    public bool AllowLegacyProtocols { get; set; }

    /// <summary>
    /// Additional <see cref="SslProtocols"/> flags merged into <see cref="Versions"/>. Only honoured when
    /// <see cref="AllowLegacyProtocols"/> is set for pre-1.2 values.
    /// </summary>
    public SslProtocols ExtraSslProtocols { get; set; } = SslProtocols.None;

    /// <summary>
    /// Explicit cipher suite list. Each entry is an IANA name (for example <c>TLS_AES_128_GCM_SHA256</c>) or a
    /// common OpenSSL alias (for example <c>ECDHE-RSA-AES128-GCM-SHA256</c>).
    /// <para>
    /// Only supported on Linux/macOS. On Windows this throws <see cref="PlatformNotSupportedException"/> during
    /// option validation because Schannel does not expose per-process cipher suite configuration.
    /// </para>
    /// </summary>
    public IReadOnlyList<string>? CipherSuites { get; set; }

    /// <summary>Cipher suite preset, used when <see cref="CipherSuites"/> is not set.</summary>
    public CipherSuitePreset Preset { get; set; } = CipherSuitePreset.SystemDefault;

    /// <summary>Certificate validation policy.</summary>
    public FlexCertValidation Validation { get; set; } = new();

    /// <summary>Client certificates for mutual TLS.</summary>
    public X509CertificateCollection? ClientCertificates { get; set; }

    /// <summary>Certificate revocation checking. Defaults to <see cref="X509RevocationMode.NoCheck"/>.</summary>
    public X509RevocationMode RevocationCheck { get; set; } = X509RevocationMode.NoCheck;

    /// <summary>Allow TLS session resumption. Ignored on Linux when an explicit cipher suite policy is used.</summary>
    public bool AllowTlsResumption { get; set; } = true;

    internal void Validate()
    {
        if ((Versions & ~(TlsVersions.Tls12 | TlsVersions.Tls13)) != 0)
        {
            throw new ArgumentOutOfRangeException(nameof(Versions), Versions, "Unknown TLS version flags.");
        }

        if (Mode == SniMode.Decoy)
        {
            if (string.IsNullOrWhiteSpace(DecoySni))
            {
                throw new ArgumentException(
                    $"{nameof(DecoySni)} is required when {nameof(Mode)} is {nameof(SniMode.Decoy)}.", nameof(DecoySni));
            }

            if (IPAddress.TryParse(DecoySni, out _))
            {
                throw new ArgumentException(
                    $"{nameof(DecoySni)} must be a DNS name, not an IP literal: RFC 6066 forbids IP addresses in SNI.",
                    nameof(DecoySni));
            }

            if (DecoySni.Length > 253 || !Uri.CheckHostName(DecoySni).Equals(UriHostNameType.Dns))
            {
                throw new ArgumentException($"'{DecoySni}' is not a valid DNS host name.", nameof(DecoySni));
            }
        }

        if (CipherSuites is { Count: 0 })
        {
            throw new ArgumentException($"{nameof(CipherSuites)} was set to an empty collection.", nameof(CipherSuites));
        }

        if (CipherSuites is not null && Preset != CipherSuitePreset.SystemDefault)
        {
            throw new InvalidOperationException(
                $"{nameof(CipherSuites)} and {nameof(Preset)} are mutually exclusive.");
        }

        TlsCipherCatalog.Validate(this);

#pragma warning disable SYSLIB0039 // Tls/Tls11 are obsolete but intentionally exposed behind AllowLegacyProtocols.
        if (!AllowLegacyProtocols &&
            (ExtraSslProtocols & (SslProtocols.Tls | SslProtocols.Tls11)) != 0)
        {
            throw new ArgumentException(
                $"TLS 1.0/1.1 were requested through {nameof(ExtraSslProtocols)} but {nameof(AllowLegacyProtocols)} is not enabled.",
                nameof(ExtraSslProtocols));
        }
#pragma warning restore SYSLIB0039

        Validation.Validate();

        if (Validation.Mode == CertValidationMode.SystemAndHostNameOrDecoy && Mode != SniMode.Decoy)
        {
            throw new ArgumentException(
                $"{nameof(CertValidationMode.SystemAndHostNameOrDecoy)} requires {nameof(FlexTlsOptions.Mode)} to be " +
                $"{nameof(SniMode.Decoy)}; otherwise there is no decoy name to accept.",
                nameof(Mode));
        }
    }
}

/// <summary>
/// HTTP protocol selection.
/// </summary>
public sealed class FlexProtocolOptions
{
    /// <summary>
    /// Maximum HTTP version allowed. Defaults to HTTP/3 so that HTTP/3 is available when the caller opts in, while
    /// individual requests still default to HTTP/2 (see <see cref="DefaultRequestVersion"/>).
    /// </summary>
    public Version MaxHttpVersion { get; set; } = HttpVersion.Version30;

    /// <summary>Allow HTTP/3 when <see cref="MaxHttpVersion"/> is 3 and the platform supports QUIC.</summary>
    public bool EnableHttp3 { get; set; } = true;

    /// <summary>
    /// Allow HTTP/3 even when custom SNI or custom addressing is configured.
    /// <para>
    /// This is a leak risk: the QUIC connection path in <c>SocketsHttpHandler</c> always uses the real URI host and
    /// does not route through the connect callback, so a suppressed or decoy SNI cannot be applied. A warning is
    /// raised through <see cref="FlexHttpClientOptions.OnWarning"/> before this is used.
    /// </para>
    /// </summary>
    public bool AllowHttp3WithCustomSni { get; set; }

    /// <summary>
    /// Default HTTP version used for requests that do not set one. Defaults to HTTP/2, which negotiates HTTP/2 when
    /// the server supports it and falls back to HTTP/1.1 otherwise (via ALPN).
    /// </summary>
    public Version DefaultRequestVersion { get; set; } = HttpVersion.Version20;

    /// <summary>Default version policy applied to requests that do not specify one.</summary>
    public HttpVersionPolicy DefaultVersionPolicy { get; set; } = HttpVersionPolicy.RequestVersionOrLower;

    internal void Validate()
    {
        ValidateVersion(MaxHttpVersion, nameof(MaxHttpVersion));
        ValidateVersion(DefaultRequestVersion, nameof(DefaultRequestVersion));

        if (DefaultVersionPolicy == HttpVersionPolicy.RequestVersionExact &&
            DefaultRequestVersion > MaxHttpVersion)
        {
            // Requests would fail on every send; make the contradiction visible when the client is built instead.
            throw new ArgumentException(
                $"{nameof(DefaultRequestVersion)} is HTTP/{DefaultRequestVersion} with " +
                $"{nameof(DefaultVersionPolicy)} = {nameof(HttpVersionPolicy.RequestVersionExact)}, but " +
                $"{nameof(MaxHttpVersion)} is HTTP/{MaxHttpVersion}.",
                nameof(DefaultVersionPolicy));
        }

        if (MaxHttpVersion < HttpVersion.Version30 && EnableHttp3)
        {
            // HTTP/3 can only be reached from an HTTP/3-capable cap. Keep the flags coherent.
            EnableHttp3 = false;
        }
    }

    private static void ValidateVersion(Version version, string name)
    {
        if (version != HttpVersion.Version10 &&
            version != HttpVersion.Version11 &&
            version != HttpVersion.Version20 &&
            version != HttpVersion.Version30)
        {
            throw new ArgumentOutOfRangeException(name, version, "Supported values are 1.0, 1.1, 2.0 and 3.0.");
        }
    }
}
