using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;
using Neti.Persistence;

namespace Neti.Modules.Connections;

/// <summary>
/// Per-user accounts on backend servers that use their own OAuth: Neti is an OAuth client of each backend's
/// authorization server, and keeps each user's tokens encrypted in Postgres.
/// </summary>
public sealed class ConnectionsModule : INetiModule {
    private const string RateLimitPolicy = "neti.connections";

    /// <inheritdoc />
    public string Name => "connections";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddOptions<ConnectionsOptions>()
            .Bind(configuration.GetSection(ConnectionsOptions.Section))
            .Validate(o => o.HttpTimeout > TimeSpan.Zero && o.DiscoveryCacheDuration > TimeSpan.Zero && o.FlowLifetime > TimeSpan.Zero
                && o.RefreshAhead >= TimeSpan.Zero && o.MaxResponseBytes is >= 4096 and <= 4 * 1024 * 1024,
                $"{ConnectionsOptions.Section}: durations must be positive, MaxResponseBytes 4 KiB-4 MiB")
            .Validate(o => o.AllowedAuthorizationServers.All(McpServerNames.IsAllowedIssuer),
                $"{ConnectionsOptions.Section}:AllowedAuthorizationServers must be issuer URLs: https (http only on loopback), no query")
            .ValidateOnStart();
        services.AddModuleDbContext<ConnectionsDbContext>(configuration, ConnectionsDbContext.Schema);
        services.TryAddSingleton(TimeProvider.System);

        var issuer = configuration["Neti:Auth:Issuer"];
        services.AddSingleton(new ConnectionUrls(
            Uri.TryCreate(issuer?.TrimEnd('/') + "/", UriKind.Absolute, out var uri) ? uri : new Uri("http://localhost/")));
        var allowPrivate = configuration.GetValue<bool>($"{ConnectionsOptions.Section}:AllowPrivateAuthorizationServers");
        services.AddHttpClient(UpstreamHttp.ClientName, Configure)
            .ConfigurePrimaryHttpMessageHandler(() => allowPrivate
                ? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }
                : new SocketsHttpHandler {
                    AllowAutoRedirect = false,
                    UseCookies = false,
                    UseProxy = false,
                    ConnectCallback = PublicNetwork.ConnectPublicOnlyAsync,
                });
        services.AddHttpClient(UpstreamHttp.BackendClientName, Configure)
            .ConfigurePrimaryHttpMessageHandler(() => new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false });
        services.Configure<RateLimiterOptions>(o => o.AddPolicy(RateLimitPolicy, http => RateLimitPartition.GetFixedWindowLimiter(
            http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) })));

        services.AddSingleton(sp => new ConnectionsStore(sp.GetRequiredService<IDbContextFactory<ConnectionsDbContext>>()));
        services.AddSingleton(new UserTokenCache());
        services.AddSingleton<UpstreamHttp>();
        services.AddSingleton<UpstreamDiscovery>();
        services.AddSingleton<UpstreamTokens>();
        services.AddSingleton<UpstreamClients>();
        services.AddSingleton<UserConnections>();
        services.AddSingleton<IUserConnections>(sp => sp.GetRequiredService<UserConnections>());
    }

    private static void Configure(IServiceProvider services, HttpClient client) {
        client.Timeout = services.GetRequiredService<IOptions<ConnectionsOptions>>().Value.HttpTimeout;
        client.DefaultRequestHeaders.UserAgent.ParseAdd("Neti/1.0");
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        endpoints.MapGet("/account", () => Results.Redirect(ConnectionUrls.Area)).RequireAuthorization(NetiAuthorization.AccountPolicy);
        endpoints.MapGet(ConnectionUrls.Area, ConnectEndpoints.ListAsync).RequireAuthorization(NetiAuthorization.AccountPolicy);
        endpoints.MapGet(ConnectionUrls.Path("{server}", "client.json"), ConnectEndpoints.ClientMetadataAsync)
            .AllowAnonymous().RequireRateLimiting(RateLimitPolicy);
        endpoints.MapGet(ConnectionUrls.Path("{server}", "connect"), ConnectEndpoints.StartAsync)
            .RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(RateLimitPolicy);
        endpoints.MapGet(ConnectionUrls.Path("{server}", "callback"), ConnectEndpoints.CallbackAsync)
            .RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(RateLimitPolicy);
        endpoints.MapPost(ConnectionUrls.Path("{server}", "disconnect"), ConnectEndpoints.DisconnectAsync)
            .RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(RateLimitPolicy)
            .WithMetadata(new RequireAntiforgeryTokenAttribute());
    }
}
