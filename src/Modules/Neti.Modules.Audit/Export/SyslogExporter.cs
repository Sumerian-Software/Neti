using System.Globalization;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Neti.Modules.Audit;

internal sealed class SyslogExporter : IAuditExporter {
    private readonly SyslogExportOptions _options;
    private readonly SyslogFormatter _formatter;
    private readonly int _port;
    private readonly bool _udp;
    private readonly bool _octetCounting;
    private readonly X509Certificate2Collection? _trustedRoots;
    private readonly X509Certificate2? _clientCertificate;
    private UdpClient? _udpClient;
    private TcpClient? _tcpClient;
    private Stream? _stream;

    public SyslogExporter(SyslogExportOptions options) {
        _options = options;
        var protocol = options.Protocol.ToLowerInvariant();
        _udp = protocol == "udp";
        _port = options.Port ?? (protocol == "tls" ? 6514 : 514);
        _octetCounting = !string.Equals(options.Framing, "newline", StringComparison.OrdinalIgnoreCase);
        _formatter = new SyslogFormatter(options, options.MaxMessageBytes ?? (_udp ? 2048 : 65536));
        if (protocol == "tls") {
            if (!string.IsNullOrEmpty(options.CaCertificatePath)) {
                _trustedRoots = [];
                _trustedRoots.ImportFromPemFile(options.CaCertificatePath);
            }
            if (!string.IsNullOrEmpty(options.ClientCertificatePath)) {
                _clientCertificate = X509Certificate2.CreateFromPemFile(options.ClientCertificatePath, options.ClientKeyPath);
            }
        }
        Destination = $"syslog+{protocol}://{options.Host}:{_port.ToString(CultureInfo.InvariantCulture)}";
    }

    public string Destination { get; }

    private static readonly TimeSpan ConfirmDelay = TimeSpan.FromMilliseconds(50);

    public async Task SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken) {
        try {
            if (_udp) {
                _udpClient ??= new UdpClient(_options.Host, _port);
                foreach (var e in batch) {
                    await _udpClient.SendAsync(_formatter.Format(e), cancellationToken).ConfigureAwait(false);
                }
                return;
            }
            if (_stream is not null && ReceiverClosed()) {
                await CloseAsync().ConfigureAwait(false);
            }
            if (_stream is null) {
                await ConnectAsync(cancellationToken).ConfigureAwait(false);
            }
            var stream = _stream!;
            foreach (var e in batch) {
                var message = _formatter.Format(e);
                if (_octetCounting) {
                    await stream.WriteAsync(Encoding.ASCII.GetBytes(message.Length.ToString(CultureInfo.InvariantCulture) + " "), cancellationToken)
                        .ConfigureAwait(false);
                    await stream.WriteAsync(message, cancellationToken).ConfigureAwait(false);
                } else {
                    await stream.WriteAsync(message, cancellationToken).ConfigureAwait(false);
                    await stream.WriteAsync("\n"u8.ToArray(), cancellationToken).ConfigureAwait(false);
                }
            }
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

            // A write to a connection the receiver already dropped still "succeeds" locally; its reset shows up
            // moments later. Syslog has no acknowledgements, so wait for it, and resend the batch if it came.
            await Task.Delay(ConfirmDelay, cancellationToken).ConfigureAwait(false);
            if (ReceiverClosed()) {
                throw new IOException("The syslog receiver closed the connection; the batch will be sent again.");
            }
        } catch {
            await CloseAsync().ConfigureAwait(false);
            throw;
        }
    }

    public async ValueTask DisposeAsync() {
        await CloseAsync().ConfigureAwait(false);
        _clientCertificate?.Dispose();
    }

    private async Task ConnectAsync(CancellationToken cancellationToken) {
        TcpClient? client = new() { NoDelay = true };
        try {
            await client.ConnectAsync(_options.Host, _port, cancellationToken).ConfigureAwait(false);
            Stream stream = client.GetStream();
            if (string.Equals(_options.Protocol, "tls", StringComparison.OrdinalIgnoreCase)) {
#pragma warning disable CA2000 // Disposed asynchronously in finally unless ownership moved to _stream.
                SslStream? tls = new(stream, leaveInnerStreamOpen: false);
#pragma warning restore CA2000
                try {
                    await tls.AuthenticateAsClientAsync(new SslClientAuthenticationOptions {
                        TargetHost = _options.Host,
                        ClientCertificates = _clientCertificate is null ? null : [_clientCertificate],
                        CertificateRevocationCheckMode = _options.CheckRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck,
                        CertificateChainPolicy = _trustedRoots is null ? null : CustomTrust(_trustedRoots, _options.CheckRevocation),
                    }, cancellationToken).ConfigureAwait(false);
                    stream = tls;
                    tls = null;
                } finally {
                    if (tls is not null) {
                        await tls.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
            (_tcpClient, _stream) = (client, stream);
            client = null;
        } finally {
            client?.Dispose();
        }
    }

    /// <summary>Syslog receivers never send data, so a readable socket means the receiver closed or reset it.</summary>
    private bool ReceiverClosed() {
        var socket = _tcpClient?.Client;
        try {
            return socket is null || !socket.Connected || socket.Poll(0, SelectMode.SelectRead);
        } catch (SocketException) {
            return true;
        } catch (ObjectDisposedException) {
            return true;
        }
    }

    private static X509ChainPolicy CustomTrust(X509Certificate2Collection roots, bool checkRevocation) {
        var policy = new X509ChainPolicy {
            TrustMode = X509ChainTrustMode.CustomRootTrust,
            RevocationMode = checkRevocation ? X509RevocationMode.Online : X509RevocationMode.NoCheck,
        };
        policy.CustomTrustStore.AddRange(roots);
        return policy;
    }

    private async ValueTask CloseAsync() {
        if (_stream is not null) {
            await _stream.DisposeAsync().ConfigureAwait(false);
            _stream = null;
        }
        _tcpClient?.Dispose();
        _tcpClient = null;
        _udpClient?.Dispose();
        _udpClient = null;
    }
}
