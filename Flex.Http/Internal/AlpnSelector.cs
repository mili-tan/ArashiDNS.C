using System.Net;
using System.Net.Security;

namespace Flex.Http.Internal;

internal static class AlpnSelector
{
    private static readonly List<SslApplicationProtocol> Http2Only = [SslApplicationProtocol.Http2];

    private static readonly List<SslApplicationProtocol> Http2OrHttp11 =
        [SslApplicationProtocol.Http2, SslApplicationProtocol.Http11];

    /// <summary>
    /// Mirrors <c>HttpConnectionPool.GetSslOptionsForRequest</c> so that the client-initiated TLS handshake offers
    /// exactly the ALPN set the connection pool would have offered. Returning <see langword="null"/> means
    /// "do not send an ALPN extension", which is what the runtime does for HTTP/1.1-only connections.
    /// </summary>
    public static List<SslApplicationProtocol>? Select(HttpRequestMessage request, FlexProtocolOptions protocols)
    {
        if (protocols.MaxHttpVersion < HttpVersion.Version20)
        {
            return null;
        }

        if (request.Version.Major >= 2 &&
            request.VersionPolicy != HttpVersionPolicy.RequestVersionOrLower)
        {
            return Http2Only;
        }

        if (request.Version.Major >= 2 ||
            request.VersionPolicy == HttpVersionPolicy.RequestVersionOrHigher)
        {
            return Http2OrHttp11;
        }

        return null;
    }
}
