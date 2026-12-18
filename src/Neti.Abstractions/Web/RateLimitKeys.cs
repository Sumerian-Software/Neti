using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Security;

namespace Neti.Abstractions.Web;

/// <summary>
/// Addresses many people share, such as an office or VPN's way out to the internet, or an AI vendor's servers that call
/// Neti for every user. Per-address rate limits from these are multiplied so one busy network doesn't lock everyone out.
/// </summary>
public sealed class SharedNetworkOptions {
    /// <summary>Address ranges in CIDR form, e.g. <c>203.0.113.0/24</c>.</summary>
    public IList<string> SharedNetworks { get; } = [];

    /// <summary>How many times the usual per-address limit a shared network gets.</summary>
    public int SharedMultiplier { get; set; } = 10;

    internal IReadOnlyList<IPNetwork> Parsed => _parsed ??= [.. SharedNetworks.Select(IPNetwork.Parse)];

    private IReadOnlyList<IPNetwork>? _parsed;
}

/// <summary>How rate limiters group requests: per signed-in person, otherwise per client address.</summary>
public static class RateLimitKeys {
    /// <summary>The client address with IPv4-mapped IPv6 addresses written as IPv4.</summary>
    public static string ClientIp(HttpContext http) {
        ArgumentNullException.ThrowIfNull(http);
        var address = http.Connection.RemoteIpAddress;
        return address is null ? "unknown" : (address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address).ToString();
    }

    /// <summary>The person when signed in, otherwise the client address.</summary>
    public static string For(HttpContext http) {
        ArgumentNullException.ThrowIfNull(http);
        return http.User.FindFirst(NetiClaims.Subject)?.Value is { } subject ? "sub:" + subject : "ip:" + ClientIp(http);
    }

    /// <summary>The limit for this request: multiplied when an anonymous request comes from a shared network.</summary>
    public static int Limit(HttpContext http, int perMinute) {
        ArgumentNullException.ThrowIfNull(http);
        if (http.User.FindFirst(NetiClaims.Subject) is not null || http.Connection.RemoteIpAddress is not { } address) {
            return perMinute;
        }
        var options = http.RequestServices.GetService<IOptions<SharedNetworkOptions>>()?.Value;
        if (options is null) {
            return perMinute;
        }
        address = address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
        return options.Parsed.Any(n => n.Contains(address)) ? perMinute * Math.Max(1, options.SharedMultiplier) : perMinute;
    }
}
