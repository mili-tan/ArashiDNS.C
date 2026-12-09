using System.Net;

namespace Flex.Http.Internal;

/// <summary>
/// Applies per-request knobs (Host header override, HTTP version cap, HTTP/3 policy) before the request reaches
/// <see cref="System.Net.Http.SocketsHttpHandler"/>. Keeping this in a <see cref="DelegatingHandler"/> means the same
/// behaviour is available to <see cref="FlexHttpClient"/> and to raw handler users.
/// </summary>
internal static class FlexRequestPolicy
{
    public static void Apply(HttpRequestMessage request, FlexHttpClientOptions options)
    {
        if (options.HostHeaderOverride is { } host)
        {
            request.Headers.Host = host;
        }

        FlexProtocolOptions protocols = options.Protocols;
        Version version = request.Version;
        HttpVersionPolicy policy = request.VersionPolicy;

        // An explicit cap is a hard limit; silently ignoring an exact-version request would hide a configuration
        // mistake. (HTTP/3 auto-disable below is library policy, so it degrades gracefully instead of throwing.)
        Version cap = protocols.MaxHttpVersion;
        if (version > cap)
        {
            if (policy == HttpVersionPolicy.RequestVersionExact)
            {
                throw new NotSupportedException(
                    $"The request requires HTTP/{version} with {nameof(HttpVersionPolicy.RequestVersionExact)}, " +
                    $"but {nameof(FlexProtocolOptions.MaxHttpVersion)} is HTTP/{cap}. Raise the cap or relax the " +
                    "version policy.");
            }

            version = cap;
            if (policy == HttpVersionPolicy.RequestVersionOrHigher)
            {
                policy = HttpVersionPolicy.RequestVersionOrLower;
            }
        }

        // HTTP/3 is disabled for this client. The runtime attempts it when the request version is 3.x OR when the
        // policy asks for "or higher", so both have to be neutralized. Pinning at HTTP/2 and, where necessary,
        // downgrading the policy keeps the HTTP/2 upgrade semantics while never opening a QUIC connection.
        if (!protocols.EnableHttp3)
        {
            if (version.Major >= 3)
            {
                if (policy == HttpVersionPolicy.RequestVersionExact)
                {
                    // The caller demanded HTTP/3 while the client is not allowed to use it. Downgrading would return
                    // a response that does not match the request, so fail the same way as a cap violation.
                    throw new NotSupportedException(
                        $"The request requires HTTP/{version} with {nameof(HttpVersionPolicy.RequestVersionExact)}, " +
                        $"but HTTP/3 is disabled for this client. Enable {nameof(FlexProtocolOptions.EnableHttp3)} " +
                        $"(and {nameof(FlexProtocolOptions.AllowHttp3WithCustomSni)} when custom SNI is in use) or " +
                        "relax the version policy.");
                }

                version = HttpVersion.Version20;
            }

            if (policy == HttpVersionPolicy.RequestVersionOrHigher)
            {
                if (version.Major < 2 && protocols.MaxHttpVersion >= HttpVersion.Version20)
                {
                    version = HttpVersion.Version20;
                }

                policy = HttpVersionPolicy.RequestVersionOrLower;
            }
        }

        request.Version = version;
        request.VersionPolicy = policy;
    }
}
