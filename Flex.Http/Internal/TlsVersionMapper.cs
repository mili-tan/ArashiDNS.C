using System.Security.Authentication;

namespace Flex.Http.Internal;

internal static class TlsVersionMapper
{
#pragma warning disable SYSLIB0039 // Tls and Tls11 are obsolete, but we expose them as an explicit opt-in.
    public static SslProtocols ToSslProtocols(TlsVersions versions, SslProtocols extra)
    {
        SslProtocols result = SslProtocols.None;

        if ((versions & TlsVersions.Tls12) != 0)
        {
            result |= SslProtocols.Tls12;
        }

        if ((versions & TlsVersions.Tls13) != 0)
        {
            result |= SslProtocols.Tls13;
        }

        // ExtraSslProtocols only reaches pre-1.2 values when the caller opted in; FlexTlsOptions.Validate
        // enforces that, but we never silently drop explicit flags here.
        result |= extra;
        return result;
    }
#pragma warning restore SYSLIB0039
}
