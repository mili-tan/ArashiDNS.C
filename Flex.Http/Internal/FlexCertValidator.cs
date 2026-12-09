using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Flex.Http.Internal;

internal static class FlexCertValidator
{
    private static readonly Oid s_serverAuthOid = new("1.3.6.1.5.5.7.3.1", "serverAuth");

    /// <summary>
    /// Validates a remote certificate for a connection whose TLS handshake this library performed itself. The
    /// platform chain was built with <see cref="X509VerificationFlags.IgnoreInvalidName"/>, so the host name is
    /// checked here against the real server name rather than against the (possibly suppressed or fake) SNI value.
    /// </summary>
    public static bool Validate(
        string serverName,
        FlexTlsOptions tls,
        X509Certificate? certificate,
        X509Chain? platformChain,
        SslPolicyErrors errors)
    {
        return ValidateCore(serverName, checkHostName: true, tls, certificate, platformChain, errors);
    }

    /// <summary>
    /// Validates a certificate for a connection the runtime owns (an HTTPS proxy tunnel or HTTP/3). The runtime
    /// compared the certificate with the server name it used, so a name mismatch is reported through
    /// <paramref name="errors"/> and is checked there instead of against a caller-supplied name.
    /// </summary>
    public static bool ValidateRuntimeOwned(
        FlexTlsOptions tls,
        X509Certificate? certificate,
        X509Chain? platformChain,
        SslPolicyErrors errors)
    {
        return ValidateCore(serverName: null, checkHostName: false, tls, certificate, platformChain, errors);
    }

    /// <summary>
    /// True when the configured validation differs from the platform default, meaning the runtime-owned TLS paths
    /// (HTTPS proxy tunnel and HTTP/3) need the library's callback to honour it.
    /// </summary>
    public static bool RequiresRuntimeCallback(FlexTlsOptions tls)
        => tls.Validation.Mode != CertValidationMode.SystemAndHostName ||
           tls.Validation.CustomCallback is not null ||
           tls.Validation.CustomTrustRoots is { Count: > 0 };
    private static bool ValidateCore(
        string? serverName,
        bool checkHostName,
        FlexTlsOptions tls,
        X509Certificate? certificate,
        X509Chain? platformChain,
        SslPolicyErrors errors)
    {
        FlexCertValidation validation = tls.Validation;

        X509Certificate2? cert = certificate as X509Certificate2;
        if (cert is null && certificate is not null)
        {
            cert = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
        }

        if (validation.CustomCallback is { } callback)
        {
            // Report an accurate error set to the callback: retry the chain against caller-supplied roots so the
            // chain-error bit reflects the caller's trust settings, and recompute the name-mismatch bit from the names
            // this validation mode accepts (the platform compared against the SNI value this library chose).
            SslPolicyErrors reported = errors;
            if ((reported & SslPolicyErrors.RemoteCertificateChainErrors) != 0 &&
                validation.CustomTrustRoots is { Count: > 0 } callbackRoots &&
                cert is not null &&
                TrustsCustomRoots(cert, platformChain, tls, callbackRoots))
            {
                reported &= ~SslPolicyErrors.RemoteCertificateChainErrors;
            }

            if (cert is not null)
            {
                // The platform compared the certificate against the SNI value this library chose (empty or decoy), or
                // - for runtime-owned paths - against the real server name. Recompute the name-mismatch bit from the
                // names this validation mode actually accepts so the callback sees an accurate error set.
                if (IsNameAccepted(cert, serverName, checkHostName, validation, tls, errors))
                {
                    reported &= ~SslPolicyErrors.RemoteCertificateNameMismatch;
                }
                else
                {
                    reported |= SslPolicyErrors.RemoteCertificateNameMismatch;
                }
            }

            return callback(cert, platformChain, reported);
        }

        if (cert is null)
        {
            return false;
        }

        // Pinned and None intentionally ignore the chain: the caller made an explicit trust decision.
        if (validation.Mode == CertValidationMode.None)
        {
            return true;
        }

        if (validation.Mode == CertValidationMode.Pinned)
        {
            return ThumbprintMatches(cert, validation.PinnedThumbprint!);
        }

        if (validation.Mode == CertValidationMode.ValidityOnly)
        {
            // Ignore trust and the host name, but still reject a certificate that is not currently valid. The platform
            // reports expiry/not-yet-valid as a chain error, so DateTime checks are done directly to stay independent
            // of whether a chain could even be built.
            return IsWithinValidityPeriod(cert);
        }

        // Trust the platform's chain evaluation first. It used the intermediate certificates the server sent and the
        // operating system trust store, exactly like the default HttpClient behaviour.
        bool chainTrusted = (errors & SslPolicyErrors.RemoteCertificateChainErrors) == 0;
        if (!chainTrusted && validation.CustomTrustRoots is { Count: > 0 } customRoots)
        {
            // Retry against the caller's roots, reusing the intermediates the platform already discovered so that a
            // private CA with a real hierarchy works without AIA fetching (which .NET never performs for TLS).
            chainTrusted = TrustsCustomRoots(cert, platformChain, tls, customRoots);
        }

        if (!chainTrusted)
        {
            return false;
        }

        if (validation.Mode == CertValidationMode.SystemOnly)
        {
            return true;
        }

        return IsNameAccepted(cert, serverName, checkHostName, validation, tls, errors);
    }

    /// <summary>
    /// Name check used once the chain is trusted. The default accepts only the real server name; the opt-in
    /// <see cref="CertValidationMode.SystemAndHostNameOrDecoy"/> also accepts the decoy name that was actually sent
    /// as SNI.
    /// </summary>
    private static bool IsNameAccepted(
        X509Certificate2 certificate,
        string? serverName,
        bool checkHostName,
        FlexCertValidation validation,
        FlexTlsOptions tls,
        SslPolicyErrors errors)
    {
        // Runtime-owned paths (HTTPS proxy tunnel, HTTP/3) validated the certificate against the real server name
        // themselves, so their own mismatch bit is authoritative there.
        if (!checkHostName)
        {
            return (errors & SslPolicyErrors.RemoteCertificateNameMismatch) == 0;
        }

        if (MatchesHostName(certificate, serverName!))
        {
            return true;
        }

        if (validation.Mode != CertValidationMode.SystemAndHostNameOrDecoy ||
            tls.Mode != SniMode.Decoy ||
            string.IsNullOrWhiteSpace(tls.DecoySni))
        {
            return false;
        }

        return MatchesHostName(certificate, HttpHost.ToAscii(tls.DecoySni));
    }

    private static bool TrustsCustomRoots(
        X509Certificate2 certificate,
        X509Chain? platformChain,
        FlexTlsOptions tls,
        X509Certificate2Collection customRoots)
    {
        var chain = new X509Chain();
        try
        {
            chain.ChainPolicy.RevocationMode = tls.RevocationCheck;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;

            // Mirror the platform chain: a server certificate must be valid for server authentication. Without this
            // a certificate that is only valid for clientAuth would be accepted as a server certificate.
            chain.ChainPolicy.ApplicationPolicy.Add(s_serverAuthOid);

            foreach (X509Certificate2 root in customRoots)
            {
                chain.ChainPolicy.CustomTrustStore.Add(root);
            }

            if (platformChain is not null)
            {
                for (int i = 1; i < platformChain.ChainElements.Count; i++)
                {
                    chain.ChainPolicy.ExtraStore.Add(platformChain.ChainElements[i].Certificate);
                }
            }

            return chain.Build(certificate);
        }
        catch
        {
            return false;
        }
        finally
        {
            chain.Dispose();
        }
    }

    private static bool MatchesHostName(X509Certificate2 certificate, string serverName)
    {
        if (string.IsNullOrEmpty(serverName))
        {
            return false;
        }

        try
        {
            return certificate.MatchesHostname(serverName);
        }
        catch (CryptographicException)
        {
            return false;
        }
    }

    private static bool IsWithinValidityPeriod(X509Certificate2 certificate)
    {
        // NotBefore/NotAfter are UTC; compare in UTC so the local time zone cannot skew the check another way than the
        // platform does. This intentionally does not build a chain: only the certificate's own window is checked.
        DateTime now = DateTime.UtcNow;
        return certificate.NotBefore.ToUniversalTime() <= now &&
               now <= certificate.NotAfter.ToUniversalTime();
    }

    private static bool ThumbprintMatches(X509Certificate2 certificate, string expected)
    {
        string normalized = NormalizeThumbprint(expected);
        string actual = NormalizeThumbprint(certificate.Thumbprint);
        return actual.Length != 0 &&
               string.Equals(actual, normalized, StringComparison.OrdinalIgnoreCase);
    }

    private static string NormalizeThumbprint(string? value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return string.Empty;
        }

        Span<char> buffer = value.Length <= 128 ? stackalloc char[value.Length] : new char[value.Length];
        int index = 0;
        foreach (char c in value)
        {
            if (c is ':' or ' ' or '-')
            {
                continue;
            }

            buffer[index++] = char.ToUpperInvariant(c);
        }

        return new string(buffer[..index]);
    }
}
