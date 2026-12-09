namespace Flex.Http;

/// <summary>
/// Controls what value, if any, the client puts in the TLS Server Name Indication (SNI) extension.
/// </summary>
public enum SniMode
{
    /// <summary>
    /// Send the real host name taken from the request (the same behaviour as a stock <see cref="System.Net.Http.HttpClient"/>).
    /// IP literals are never sent as SNI, per RFC 6066.
    /// </summary>
    MatchHost = 0,

    /// <summary>
    /// Do not send the SNI extension at all (implemented by setting <c>TargetHost</c> to an empty string).
    /// </summary>
    None = 1,

    /// <summary>
    /// Send a decoy host name instead of the real one, see <see cref="FlexTlsOptions.DecoySni"/>.
    /// </summary>
    Decoy = 2,
}

/// <summary>
/// TLS protocol versions. A friendly replacement for <see cref="System.Security.Authentication.SslProtocols"/>.
/// </summary>
[Flags]
public enum TlsVersions
{
    /// <summary>Let the operating system decide (recommended).</summary>
    SystemDefault = 0,

    Tls12 = 1 << 0,

    Tls13 = 1 << 1,

    /// <summary>Convenience alias for <see cref="Tls12"/> | <see cref="Tls13"/>.</summary>
    Tls12And13 = Tls12 | Tls13,
}

/// <summary>
/// Preferred address family when more than one address is available.
/// </summary>
public enum AddressFamilyPreference
{
    /// <summary>Try IPv6 first, then IPv4 (RFC 8305 style Happy Eyeballs).</summary>
    PreferIPv6 = 0,

    /// <summary>Try IPv4 first, then IPv6.</summary>
    PreferIPv4 = 1,

    /// <summary>Use the order returned by the resolver.</summary>
    AsResolved = 2,
}

/// <summary>
/// How the server certificate is validated.
/// </summary>
public enum CertValidationMode
{
    /// <summary>
    /// Validate the chain with the operating system trust store <em>and</em> match the certificate against the real
    /// host name. This is the recommended default and stays safe even when SNI is suppressed or replaced.
    /// </summary>
    SystemAndHostName = 0,

    /// <summary>
    /// Validate the chain against the trust store (the OS store by default, i.e. public CAs plus any
    /// <see cref="FlexCertValidation.CustomTrustRoots"/>), but do <em>not</em> check the host name.
    /// <para>
    /// This is the mode for "a valid certificate from a trusted CA with a valid date, but the domain does not need to
    /// match". A self-signed or otherwise untrusted certificate is rejected, and an expired or not-yet-valid one is
    /// rejected as well. For "ignore trust too and only check the date", see <see cref="ValidityOnly"/>.
    /// </para>
    /// </summary>
    SystemOnly = 1,

    /// <summary>
    /// Validate the chain, then accept the certificate when it matches <em>either</em> the real host name or the
    /// configured decoy SNI. Only valid together with <see cref="SniMode.Decoy"/>.
    /// <para>
    /// This is weaker than <see cref="SystemAndHostName"/>: a server that fronts many virtual hosts (or an attacker)
    /// can present a certificate that is valid only for the decoy name. Prefer the default unless a decoy-only
    /// certificate is expected on the wire.
    /// </para>
    /// </summary>
    SystemAndHostNameOrDecoy = 4,

    /// <summary>
    /// Accept any certificate the server presents, regardless of trust chain, host name, validity period or EKU. This
    /// is the strongest bypass and is intended for debugging only.
    /// <para>
    /// It is not "accept no certificate": if the server presents nothing, the handshake still fails.
    /// </para>
    /// </summary>
    None = 2,

    /// <summary>Require an exact certificate thumbprint match. The trust chain is not evaluated in this mode.</summary>
    Pinned = 3,

    /// <summary>
    /// Accept any certificate that is currently within its own validity period, ignoring both the trust chain and the
    /// host name. This is more permissive than <see cref="SystemOnly"/>: a self-signed or untrusted certificate is
    /// accepted, but an expired or not-yet-valid one is still rejected.
    /// <para>
    /// Only use this when you specifically want to skip CA validation. When you want "a trusted CA signed it and the
    /// date is valid, but the domain does not need to match", use <see cref="SystemOnly"/> instead - for that case it
    /// still rejects self-signed certificates.
    /// </para>
    /// </summary>
    ValidityOnly = 5,
}

/// <summary>
/// Well-known cipher suite bundles that can be selected without knowing individual suite names.
/// </summary>
public enum CipherSuitePreset
{
    /// <summary>Use the operating system default list.</summary>
    SystemDefault = 0,

    /// <summary>TLS 1.3 suites plus modern AEAD TLS 1.2 suites.</summary>
    Modern = 1,

    /// <summary>TLS 1.2 AEAD suites only.</summary>
    Tls12Only = 2,

    /// <summary>A list close to what mainstream browsers offer.</summary>
    BrowserLike = 3,

    /// <summary>TLS 1.3 suites only.</summary>
    Tls13Only = 4,
}
