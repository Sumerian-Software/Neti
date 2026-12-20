using System.Net;
using System.Net.Sockets;

namespace Neti.Abstractions.Web;

/// <summary>Outbound connections to addresses that came from outside, kept off loopback and private networks.</summary>
public static class PublicNetwork {
    public static async ValueTask<Stream> ConnectPublicOnlyAsync(SocketsHttpConnectionContext context, CancellationToken ct) {
        var addresses = await Dns.GetHostAddressesAsync(context.DnsEndPoint.Host, ct).ConfigureAwait(false);
        var target = addresses.FirstOrDefault(IsPublic)
            ?? throw new HttpRequestException($"{context.DnsEndPoint.Host} does not resolve to a public address");
        Socket? socket = new(target.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try {
            await socket.ConnectAsync(target, context.DnsEndPoint.Port, ct).ConfigureAwait(false);
            var stream = new NetworkStream(socket, ownsSocket: true);
            socket = null;
            return stream;
        } finally {
            socket?.Dispose();
        }
    }

    public static bool IsPublic(IPAddress address) {
        if (address.IsIPv4MappedToIPv6) {
            address = address.MapToIPv4();
        }
        if (IPAddress.IsLoopback(address)) {
            return false;
        }
        if (address.AddressFamily == AddressFamily.InterNetwork) {
            var b = address.GetAddressBytes();
            return !(b[0] == 0 || b[0] == 10 || b[0] >= 224
                || (b[0] == 100 && b[1] >= 64 && b[1] <= 127)
                || (b[0] == 169 && b[1] == 254)
                || (b[0] == 172 && b[1] >= 16 && b[1] <= 31)
                || (b[0] == 192 && b[1] == 0 && b[2] == 0)
                || (b[0] == 192 && b[1] == 168)
                || (b[0] == 198 && (b[1] == 18 || b[1] == 19)));
        }
        if (address.AddressFamily == AddressFamily.InterNetworkV6) {
            var b = address.GetAddressBytes();
            if (Starts(b, 0x00, 0x64, 0xFF, 0x9B, 0, 0, 0, 0, 0, 0, 0, 0)) {
                return IsPublic(new IPAddress(b.AsSpan(12, 4)));
            }
            if (b[0] == 0x20 && b[1] == 0x02) {
                return IsPublic(new IPAddress(b.AsSpan(2, 4)));
            }
            // 64:ff9b:1::/48 local NAT64, ::/96 IPv4-compatible, ::ffff:0:0:0/96 SIIT and 2001::/32 Teredo can all reach IPv4 we can't check.
            return !(address.IsIPv6LinkLocal || address.IsIPv6SiteLocal || address.IsIPv6Multicast || address.IsIPv6Teredo
                || (b[0] & 0xFE) == 0xFC
                || Starts(b, 0x00, 0x64, 0xFF, 0x9B, 0x00, 0x01)
                || Starts(b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
                || Starts(b, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0, 0));
        }
        return false;
    }

    private static bool Starts(byte[] bytes, params ReadOnlySpan<byte> prefix) => bytes.AsSpan().StartsWith(prefix);
}
