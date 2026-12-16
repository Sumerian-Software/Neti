namespace Neti.Modules.Auth;

/// <summary>Connects only to public addresses, so a client_id URL cannot make Neti reach into private networks.</summary>
internal static class SafeHttp {
    public const string ClientName = "neti.client-metadata";

    public static SocketsHttpHandler CreateHandler() => new() {
        AllowAutoRedirect = false,
        UseCookies = false,
        UseProxy = false,
        PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        ConnectTimeout = TimeSpan.FromSeconds(5),
        ConnectCallback = PublicNetwork.ConnectPublicOnlyAsync,
    };
}
