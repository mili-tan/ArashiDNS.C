using System.Net.Security;

namespace Flex.Http.Internal;

/// <summary>
/// Resolves human-friendly cipher suite names (IANA or common OpenSSL aliases) and bundles into the
/// <see cref="TlsCipherSuite"/> values required by <see cref="CipherSuitesPolicy"/>.
/// </summary>
internal static class TlsCipherCatalog
{
    private static readonly Dictionary<string, TlsCipherSuite> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        // TLS 1.3
        ["TLS_AES_128_GCM_SHA256"] = TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        ["TLS_AES_256_GCM_SHA384"] = TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        ["TLS_CHACHA20_POLY1305_SHA256"] = TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,

        // TLS 1.2 ECDHE + AEAD
        ["ECDHE-RSA-AES128-GCM-SHA256"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        ["ECDHE-RSA-AES256-GCM-SHA384"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        ["ECDHE-ECDSA-AES128-GCM-SHA256"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ["ECDHE-ECDSA-AES256-GCM-SHA384"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        ["ECDHE-RSA-CHACHA20-POLY1305"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        ["ECDHE-ECDSA-CHACHA20-POLY1305"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        ["DHE-RSA-AES128-GCM-SHA256"] = TlsCipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256,
        ["DHE-RSA-AES256-GCM-SHA384"] = TlsCipherSuite.TLS_DHE_RSA_WITH_AES_256_GCM_SHA384,

        // TLS 1.2 RSA + AEAD
        ["AES128-GCM-SHA256"] = TlsCipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
        ["AES256-GCM-SHA384"] = TlsCipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384,

        // TLS 1.2 ECDHE + CBC
        ["ECDHE-RSA-AES128-SHA"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
        ["ECDHE-RSA-AES256-SHA"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
        ["ECDHE-ECDSA-AES128-SHA"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,
        ["ECDHE-ECDSA-AES256-SHA"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,
        ["ECDHE-RSA-AES128-SHA256"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
        ["ECDHE-RSA-AES256-SHA384"] = TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,
        ["ECDHE-ECDSA-AES128-SHA256"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,
        ["ECDHE-ECDSA-AES256-SHA384"] = TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,

        // TLS 1.2 RSA + CBC
        ["AES128-SHA"] = TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
        ["AES256-SHA"] = TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA,
        ["AES128-SHA256"] = TlsCipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA256,
        ["AES256-SHA256"] = TlsCipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,

        // Legacy
        ["DES-CBC3-SHA"] = TlsCipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
    };

    private static readonly TlsCipherSuite[] ModernSuites =
    [
        TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];

    private static readonly TlsCipherSuite[] Tls12Suites =
    [
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ];

    private static readonly TlsCipherSuite[] Tls13Suites =
    [
        TlsCipherSuite.TLS_AES_128_GCM_SHA256,
        TlsCipherSuite.TLS_AES_256_GCM_SHA384,
        TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    ];

    /// <summary>
    /// Returns the configured suite list, or <see langword="null"/> when the OS default should be used.
    /// Unknown names throw <see cref="ArgumentException"/> so that option validation fails fast.
    /// </summary>
    public static IReadOnlyList<TlsCipherSuite>? Resolve(FlexTlsOptions tls)
    {
        if (tls.CipherSuites is { Count: > 0 } names)
        {
            var suites = new List<TlsCipherSuite>(names.Count);
            foreach (string name in names)
            {
                TlsCipherSuite suite = Parse(name);
                if (!suites.Contains(suite))
                {
                    suites.Add(suite);
                }
            }

            return suites;
        }

        return tls.Preset switch
        {
            CipherSuitePreset.SystemDefault => null,
            CipherSuitePreset.Modern => ModernSuites,
            CipherSuitePreset.BrowserLike => ModernSuites,
            CipherSuitePreset.Tls12Only => Tls12Suites,
            CipherSuitePreset.Tls13Only => Tls13Suites,
            _ => throw new ArgumentOutOfRangeException(nameof(tls.Preset), tls.Preset, "Unknown cipher suite preset."),
        };
    }

    /// <summary>
    /// Builds the platform policy, or returns <see langword="null"/> for the OS default.
    /// Throws <see cref="PlatformNotSupportedException"/> on platforms without per-process cipher control.
    /// </summary>
    public static CipherSuitesPolicy? CreatePolicy(FlexTlsOptions tls)
    {
        IReadOnlyList<TlsCipherSuite>? suites = Resolve(tls);
        if (suites is null)
        {
            return null;
        }

        EnsurePlatformSupportsPolicy();
        try
        {
#pragma warning disable CA1416 // CipherSuitesPolicy is unsupported on Windows; EnsurePlatformSupportsPolicy rejects it first.
            return new CipherSuitesPolicy(suites);
#pragma warning restore CA1416
        }
        catch (PlatformNotSupportedException ex)
        {
            // Some non-Windows platforms (notably Apple TLS) also lack this API. Surface a consistent, actionable
            // message instead of the bare runtime text.
            throw new PlatformNotSupportedException(
                "This platform's TLS backend does not support per-client cipher suite selection " +
                "(CipherSuitesPolicy). Remove the CipherSuites/Preset setting and use the OS default, or configure " +
                "cipher suites machine-wide.",
                ex);
        }
    }

    /// <summary>
    /// Validates names and platform support without constructing an actual policy.
    /// </summary>
    public static void Validate(FlexTlsOptions tls)
    {
        IReadOnlyList<TlsCipherSuite>? suites = Resolve(tls);
        if (suites is not null)
        {
            EnsurePlatformSupportsPolicy();
            if (suites.Count == 0)
            {
                throw new ArgumentException("No usable cipher suites were resolved.", nameof(tls));
            }

            bool hasTls13 = false;
            bool hasTls12OrLower = false;
            foreach (TlsCipherSuite suite in suites)
            {
                if (IsTls13Suite(suite))
                {
                    hasTls13 = true;
                }
                else
                {
                    hasTls12OrLower = true;
                }
            }

            if ((tls.Versions & TlsVersions.Tls13) != 0 && !hasTls13)
            {
                throw new ArgumentException(
                    "TLS 1.3 was requested but the cipher suite list contains no TLS 1.3 suite.",
                    nameof(tls));
            }

            if ((tls.Versions & TlsVersions.Tls12) != 0 && !hasTls12OrLower)
            {
                throw new ArgumentException(
                    "TLS 1.2 was requested but the cipher suite list contains no TLS 1.2-or-lower suite.",
                    nameof(tls));
            }
        }
    }

    private static bool IsTls13Suite(TlsCipherSuite suite)
        => suite is TlsCipherSuite.TLS_AES_128_GCM_SHA256
            or TlsCipherSuite.TLS_AES_256_GCM_SHA384
            or TlsCipherSuite.TLS_CHACHA20_POLY1305_SHA256;

    public static TlsCipherSuite Parse(string name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Cipher suite names must not be empty.", nameof(name));
        }

        string trimmed = name.Trim();
        if (Aliases.TryGetValue(trimmed, out TlsCipherSuite alias))
        {
            return alias;
        }

        string candidate = trimmed.Replace('-', '_');
        if (!candidate.StartsWith("TLS_", StringComparison.OrdinalIgnoreCase))
        {
            candidate = "TLS_" + candidate;
        }

        if (Enum.TryParse(candidate, ignoreCase: true, out TlsCipherSuite suite) && Enum.IsDefined(suite))
        {
            return suite;
        }

        throw new ArgumentException(
            $"Unknown cipher suite '{name}'. Use an IANA name such as 'TLS_AES_128_GCM_SHA256' or a common " +
            "OpenSSL alias such as 'ECDHE-RSA-AES128-GCM-SHA256'.",
            nameof(name));
    }

    private static void EnsurePlatformSupportsPolicy()
    {
        if (OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Per-client cipher suite selection is not supported on Windows because Schannel does not expose " +
                "CipherSuitesPolicy. Either (1) run on Linux/macOS, (2) configure cipher suites machine-wide with " +
                "Windows group policy or the SSL configuration registry, or (3) remove the CipherSuites/Preset " +
                "setting and use the OS default.");
        }
    }
}
