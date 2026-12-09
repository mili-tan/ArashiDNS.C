using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;

namespace Flex.Http.Internal;

internal sealed class FlexTlsHandshaker
{
    private readonly FlexHttpClientOptions _options;
    private readonly CipherSuitesPolicy? _cipherSuitesPolicy;

    public FlexTlsHandshaker(FlexHttpClientOptions options)
    {
        _options = options;
        _cipherSuitesPolicy = TlsCipherCatalog.CreatePolicy(options.Tls);
    }

    public async ValueTask<SslStream> HandshakeAsync(
        NetworkStream transport,
        Socket socket,
        HttpRequestMessage request,
        string serverName,
        CancellationToken cancellationToken)
    {
        FlexTlsOptions tls = _options.Tls;
        (string targetHost, string recordedSni) = SelectTargetHost(tls, serverName);

        // Captured in the validation callback: the SslStream owns the certificate object and only disposes it when the
        // RemoteCertificate property was never observed, so we copy the bytes instead of retaining the instance.
        byte[]? remoteCertificateRaw = null;
        string? remoteCertificateSubject = null;

        var authenticationOptions = new SslClientAuthenticationOptions
        {
            TargetHost = targetHost,
            ApplicationProtocols = AlpnSelector.Select(request, _options.Protocols),
            EnabledSslProtocols = TlsVersionMapper.ToSslProtocols(tls.Versions, tls.ExtraSslProtocols),
            CipherSuitesPolicy = _cipherSuitesPolicy,
            ClientCertificates = tls.ClientCertificates,
            CertificateRevocationCheckMode = tls.RevocationCheck,
            AllowTlsResume = tls.AllowTlsResumption,

            // We always drive SNI ourselves, so the platform must never reject the certificate because the name it
            // authenticated against is empty, a decoy, or an IP literal. The validation callback below performs the
            // real host-name check against the request's actual server name. The policy is also what the platform
            // uses to build the chain, so it carries the caller's revocation preference.
            CertificateChainPolicy = new X509ChainPolicy
            {
                VerificationFlags = X509VerificationFlags.IgnoreInvalidName,
                RevocationMode = tls.RevocationCheck,
                RevocationFlag = X509RevocationFlag.ExcludeRoot,
            },
            RemoteCertificateValidationCallback = (_, certificate, chain, errors) =>
            {
                if (certificate is not null)
                {
                    remoteCertificateRaw = certificate.GetRawCertData();
                    remoteCertificateSubject = certificate.Subject;
                }

                return FlexCertValidator.Validate(serverName, tls, certificate, chain, errors);
            },
        };

        var ssl = new SslStream(transport, leaveInnerStreamOpen: false);
        long started = Stopwatch.GetTimestamp();

        try
        {
            await ssl.AuthenticateAsClientAsync(authenticationOptions, cancellationToken).ConfigureAwait(false);
        }
        catch (AuthenticationException ex)
        {
            ssl.Dispose();
            throw new AuthenticationException(BuildFailureMessage(serverName, targetHost, tls, ex), ex);
        }
        catch
        {
            ssl.Dispose();
            throw;
        }

        TimeSpan duration = Stopwatch.GetElapsedTime(started);
        _options.Statistics?.OnHandshake();

        var info = new FlexConnectionInfo(
            serverName,
            socket.RemoteEndPoint as IPEndPoint,
            recordedSni,
            ssl.SslProtocol,
            ssl.NegotiatedCipherSuite,
            ssl.NegotiatedApplicationProtocol.ToString(),
            remoteCertificateRaw,
            remoteCertificateSubject,
            duration);

        _options.RaiseConnectionEstablished(info);
        return ssl;
    }

    private static (string TargetHost, string RecordedSni) SelectTargetHost(FlexTlsOptions tls, string serverName)
    {
        switch (tls.Mode)
        {
            case SniMode.None:
                return (string.Empty, string.Empty);

            case SniMode.Decoy:
            {
                string decoy = HttpHost.ToAscii(tls.DecoySni!);
                return (decoy, decoy);
            }

            default:
                // IP literals are never valid SNI values (RFC 6066). The runtime suppresses the extension for them,
                // so reflect that in the diagnostics as well.
                bool isIp = IPAddress.TryParse(serverName, out _);
                return (serverName, isIp ? string.Empty : serverName);
        }
    }

    private static string BuildFailureMessage(
        string serverName,
        string targetHost,
        FlexTlsOptions tls,
        AuthenticationException inner)
    {
        string sniKind = tls.Mode switch
        {
            SniMode.None => "SNI suppressed",
            SniMode.Decoy => $"decoy SNI '{targetHost}'",
            _ => $"SNI '{targetHost}'",
        };

        string hint = tls.Mode == SniMode.None
            ? " The server may have fallen back to a default/virtual-host certificate because no SNI was sent; " +
              "if the certificate does not match the real host name this failure is expected."
            : string.Empty;

        return $"TLS handshake with '{serverName}' failed ({sniKind}).{hint} {inner.Message}";
    }
}
