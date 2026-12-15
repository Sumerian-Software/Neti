using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;
using StackExchange.Redis;

namespace Neti.Modules.Auth;

/// <summary>
/// OAuth 2.1 authorization server for MCP clients. People sign in through upstream providers (OIDC, OAuth2, Entra);
/// clients are configured, register themselves, or are described by a metadata document.
/// </summary>
public sealed class AuthModule : INetiModule {
    private const string RateLimitPolicy = "neti.oauth";
    private const string RegisterRateLimitPolicy = "neti.oauth.register";
    private AuthOptions _settings = new();
    private bool _devSignIn;

    /// <inheritdoc />
    public string Name => "auth";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddOptions<AuthOptions>()
            .Bind(configuration.GetSection(AuthOptions.Section))
            .ValidateOnStart();
        services.AddSingleton<IValidateOptions<AuthOptions>, AuthOptionsValidator>();
        services.AddOptions<DevSignInOptions>()
            .Bind(configuration.GetSection(DevSignInOptions.Section))
            .Validate(o => !o.Enabled || o.Password.Length >= DevSignInOptions.MinPasswordLength,
                $"{DevSignInOptions.Section}:Password must be at least {DevSignInOptions.MinPasswordLength} characters")
            .ValidateOnStart();
        _settings = configuration.GetSection(AuthOptions.Section).Get<AuthOptions>() ?? new AuthOptions();
        _devSignIn = configuration.GetValue<bool>($"{DevSignInOptions.Section}:Enabled");

        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<ITokenStore>(sp => {
            var time = sp.GetRequiredService<TimeProvider>();
            return sp.GetService<IConnectionMultiplexer>() is { } redis
                ? new RedisTokenStore(redis, time, sp.GetRequiredService<IOptions<AuthOptions>>().Value)
                : new InMemoryTokenStore(time);
        });
        services.TryAddSingleton<IClientStore>(sp =>
            sp.GetService<IConnectionMultiplexer>() is { } redis
                ? new RedisClientStore(redis)
                : new InMemoryClientStore(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<AccessTokenValidator>();
        services.AddSingleton<ClientRegistry>();
        services.AddSingleton<ClientMetadataResolver>();
        services.AddSingleton<ClientResolver>();
        services.AddSingleton<ClientAuthenticator>();
        services.AddSingleton<ProviderRegistry>();
        services.AddSingleton<TokenIssuer>();
        services.AddHttpClient(SafeHttp.ClientName)
            .ConfigurePrimaryHttpMessageHandler(SafeHttp.CreateHandler);

        services.Configure<RateLimiterOptions>(o => {
            o.AddPolicy(RateLimitPolicy, http => PerIp(http, 60));
            o.AddPolicy(RegisterRateLimitPolicy, http => PerIp(http, 10));
        });

        var authentication = services.AddAuthentication(NetiBearerHandler.SchemeName)
            .AddScheme<NetiBearerOptions, NetiBearerHandler>(NetiBearerHandler.SchemeName, null);
        ProviderSchemes.Add(authentication, _settings);
        authentication.AddCookie(AdminSignInEndpoint.Scheme, o => {
            o.Cookie.Name = "neti.admin";
            o.Cookie.HttpOnly = true;
            o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            // Lax, not Strict: the sign-in ends with a redirect chain that starts at the upstream provider.
            o.Cookie.SameSite = SameSiteMode.Lax;
            o.LoginPath = NetiAuthorization.AdminSignInPath;
            o.AccessDeniedPath = NetiAuthorization.AdminSignInPath;
            o.SlidingExpiration = false;
        });
        services.AddAuthorizationBuilder()
            .AddPolicy(NetiAuthorization.McpPolicy, policy => policy
                .AddAuthenticationSchemes(NetiBearerHandler.SchemeName)
                .RequireAuthenticatedUser()
                .RequireClaim(NetiClaims.Scope, AuthOptions.McpScope))
            .AddPolicy(NetiAuthorization.AdminPolicy, policy => policy
                .AddAuthenticationSchemes(AdminSignInEndpoint.Scheme)
                .RequireAuthenticatedUser()
                .RequireClaim(NetiClaims.Role, NetiClaims.AdminRole));
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        if (_devSignIn && !endpoints.ServiceProvider.GetRequiredService<IHostEnvironment>().IsDevelopment()) {
            throw new InvalidOperationException(
                $"{DevSignInOptions.Section} lets anyone with the passphrase sign in as anyone; it runs only in Development.");
        }

        var resourceMetadata = (IOptions<AuthOptions> options) =>
            Results.Json(ProtectedResourceMetadata.From(options.Value), AuthJsonContext.Default.ProtectedResourceMetadata);
        endpoints.MapGet(ProtectedResourceMetadata.Path, resourceMetadata).AllowAnonymous();
        endpoints.MapGet(ProtectedResourceMetadata.Path + "/mcp", resourceMetadata).AllowAnonymous();

        Form(endpoints.MapPost(TokenEndpoint.Path, TokenEndpoint.HandleAsync));
        Form(endpoints.MapPost(RevocationEndpoint.Path, RevocationEndpoint.HandleAsync));

        if (_settings.Registration.Enabled) {
            endpoints.MapPost(RegistrationEndpoint.Path, RegistrationEndpoint.HandleAsync)
                .AllowAnonymous()
                .DisableAntiforgery()
                .RequireRateLimiting(RegisterRateLimitPolicy);
        }

        if (_settings.Providers.Count == 0 && !_devSignIn) {
            return;
        }
        endpoints.MapGet(NetiAuthorization.AdminSignInPath, AdminSignInEndpoint.Start).AllowAnonymous().RequireRateLimiting(RateLimitPolicy);
        endpoints.MapGet(AdminSignInEndpoint.CompletePath, AdminSignInEndpoint.CompleteAsync).AllowAnonymous().RequireRateLimiting(RateLimitPolicy);
        endpoints.MapPost(NetiAuthorization.AdminSignOutPath, AdminSignInEndpoint.SignOutAsync)
            .RequireAuthorization(NetiAuthorization.AdminPolicy)
            .WithMetadata(new RequireAntiforgeryTokenAttribute());
        endpoints.MapGet(AuthorizationServerMetadata.Path, (IOptions<AuthOptions> options) =>
                Results.Json(AuthorizationServerMetadata.From(options.Value), AuthJsonContext.Default.AuthorizationServerMetadata))
            .AllowAnonymous();
        endpoints.MapGet(AuthorizeEndpoint.Path, AuthorizeEndpoint.StartAsync).AllowAnonymous().RequireRateLimiting(RateLimitPolicy);
        endpoints.MapGet(AuthorizeEndpoint.CompletePath, AuthorizeEndpoint.CompleteAsync).AllowAnonymous().RequireRateLimiting(RateLimitPolicy);
        Form(endpoints.MapPost(AuthorizeEndpoint.ConsentPath, AuthorizeEndpoint.ConsentAsync));
        if (_devSignIn) {
            Form(endpoints.MapPost(AuthorizeEndpoint.DevPath, AuthorizeEndpoint.DevSignInAsync));
            Form(endpoints.MapPost(AdminSignInEndpoint.DevPath, AdminSignInEndpoint.DevAsync));
        }
    }

    private static void Form(RouteHandlerBuilder endpoint) =>
        endpoint.AllowAnonymous().DisableAntiforgery().RequireRateLimiting(RateLimitPolicy);

    private static RateLimitPartition<string> PerIp(HttpContext http, int permitsPerMinute) =>
        RateLimitPartition.GetFixedWindowLimiter(
            http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions {
                PermitLimit = permitsPerMinute,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            });
}
