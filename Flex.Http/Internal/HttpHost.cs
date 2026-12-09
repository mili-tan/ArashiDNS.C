using System.Globalization;
using System.Net;

namespace Flex.Http.Internal;

/// <summary>
/// Host-name helpers that mirror the runtime's own parsing so that certificate validation and connection pooling
/// agree on which name is "the server name".
/// </summary>
internal static class HttpHost
{
    /// <summary>
    /// Returns the name the connection is actually being made for. Mirrors
    /// <c>HttpConnectionPoolManager.GetConnectionKey</c>: an explicit <c>Host</c> header wins over the request URI,
    /// because that is also the value the runtime uses for the TLS server name.
    /// </summary>
    public static string GetServerName(HttpRequestMessage request)
    {
        string? hostHeader = request.Headers.Host;
        if (!string.IsNullOrWhiteSpace(hostHeader))
        {
            string parsed = ParseHostNameFromHeader(hostHeader);
            if (!string.IsNullOrEmpty(parsed))
            {
                return ToAscii(parsed);
            }
        }

        return request.RequestUri!.IdnHost;
    }

    internal static string ToAscii(string host)
    {
        if (IPAddress.TryParse(host, out _) || !host.Any(static c => c > 127))
        {
            return host;
        }

        try
        {
            return new IdnMapping().GetAscii(host);
        }
        catch (ArgumentException)
        {
            return host;
        }
    }

    /// <summary>
    /// Parses the host part out of a <c>Host</c> header value. IPv6 literals are returned without brackets so that
    /// <see cref="IPAddress.TryParse(string, out IPAddress?)"/> and certificate matching behave consistently.
    /// </summary>
    public static string ParseHostNameFromHeader(string hostHeader)
    {
        string value = hostHeader.Trim();
        if (value.Length == 0)
        {
            return string.Empty;
        }

        if (value[0] == '[')
        {
            int closing = value.IndexOf(']');
            return closing > 1 ? value[1..closing] : value;
        }

        int colon = value.IndexOf(':');
        return colon >= 0 ? value[..colon] : value;
    }
}
