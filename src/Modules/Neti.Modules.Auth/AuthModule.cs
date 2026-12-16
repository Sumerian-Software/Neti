using System.Threading.RateLimiting;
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
/// OAuth 2.1 authorization server for MCP clients. People sign in through upstream providers (OIDC or OAuth2);
/// clients are configured, register themselves, or are described by a metadata document.
/// </summary>
public sealed class AuthModule : INetiModule {
    internal const string RateLimitPolicy = "neti.oauth";
    internal const string RegisterRateLimitPolicy = "neti.oauth.register";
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
        foreach (var signIn in new[] { WebSignIn.Admin, WebSignIn.Account }) {
            authentication.AddCookie(signIn.Scheme, o => {
                o.Cookie.Name = signIn.Scheme;
                o.Cookie.HttpOnly = true;
                o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
                // Lax, not Strict: the sign-in ends with a redirect chain that starts at the upstream provider.
                o.Cookie.SameSite = SameSiteMode.Lax;
                o.LoginPath = signIn.SignInPath;
                o.AccessDeniedPath = signIn.SignInPath;
                o.SlidingExpiration = false;
            });
        }
        services.AddAuthorizationBuilder()
            .AddPolicy(NetiAuthorization.McpPolicy, policy => policy
                .AddAuthenticationSchemes(NetiBearerHandler.SchemeName)
                .RequireAuthenticatedUser()
                .RequireClaim(NetiClaims.Scope, AuthOptions.McpScope))
            .AddPolicy(NetiAuthorization.AdminPolicy, policy => policy
                .AddAuthenticationSchemes(WebSignIn.Admin.Scheme)
                .RequireAuthenticatedUser()
                .RequireClaim(NetiClaims.Role, NetiClaims.AdminRole))
            .AddPolicy(NetiAuthorization.AccountPolicy, policy => policy
                .AddAuthenticationSchemes(WebSignIn.Account.Scheme)
                .RequireAuthenticatedUser());
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        if (_devSignIn && !endpoints.ServiceProvider.GetRequiredService<IHostEnvironment>().IsDevelopment()) {
            throw new InvalidOperationException(
                $"{DevSignInOptions.Section} lets anyone with the passphrase sign in as anyone; it runs only in Development.");
        }

        var authorizeAvailable = _settings.Providers.Count > 0 || _devSignIn;
        PublishMetadata.Map(endpoints, authorizeAvailable);
        IssueToken.Map(endpoints);
        RevokeToken.Map(endpoints);
        if (_settings.Registration.Enabled) {
            RegisterClient.Map(endpoints);
        }
        if (!authorizeAvailable) {
            return;
        }
        WebSignIn.Admin.Map(endpoints, RateLimitPolicy, NetiAuthorization.AdminPolicy, _devSignIn);
        WebSignIn.Account.Map(endpoints, RateLimitPolicy, NetiAuthorization.AccountPolicy, _devSignIn);
        Authorize.Map(endpoints, _devSignIn);
    }

    /// <summary>An OAuth form POST: anonymous, no antiforgery (clients authenticate otherwise), rate limited.</summary>
    internal static void FormPost(RouteHandlerBuilder endpoint) =>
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
