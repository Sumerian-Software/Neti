using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Builder;
using Microsoft.EntityFrameworkCore;
using Neti.Persistence;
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
        services.AddSingleton<IValidateOptions<AuthOptions>>(new AuthOptionsValidator(configuration));
        services.AddOptions<DevSignInOptions>()
            .Bind(configuration.GetSection(DevSignInOptions.Section))
            .Validate(o => !o.Enabled || o.Password.Length >= DevSignInOptions.MinPasswordLength,
                $"{DevSignInOptions.Section}:Password must be at least {DevSignInOptions.MinPasswordLength} characters")
            .ValidateOnStart();
        _settings = configuration.GetSection(AuthOptions.Section).Get<AuthOptions>() ?? new AuthOptions();
        _devSignIn = configuration.GetValue<bool>($"{DevSignInOptions.Section}:Enabled");

        services.TryAddSingleton(TimeProvider.System);
        var memory = NetiStorage.IsMemory(configuration);
        services.TryAddSingleton<ITokenStore>(sp => {
            var time = sp.GetRequiredService<TimeProvider>();
            var settings = sp.GetRequiredService<IOptions<AuthOptions>>().Value;
            return sp.GetService<IConnectionMultiplexer>() is { } redis ? new RedisTokenStore(redis, time, settings)
                : memory ? new InMemoryTokenStore(time, settings)
                : new PostgresTokenStore(sp.GetRequiredService<IDbContextFactory<AuthDbContext>>(), time, settings);
        });
        services.TryAddSingleton<IClientStore>(sp =>
            sp.GetService<IConnectionMultiplexer>() is { } redis ? new RedisClientStore(redis)
                : memory ? new InMemoryClientStore(sp.GetRequiredService<TimeProvider>())
                : new PostgresClientStore(sp.GetRequiredService<IDbContextFactory<AuthDbContext>>(), sp.GetRequiredService<TimeProvider>()));
        if (!memory && string.IsNullOrWhiteSpace(configuration.GetConnectionString("Redis"))) {
            services.AddHostedService<ExpiredSignInCleanup>();
        }
        services.AddSingleton<AccessQueries>();
        services.AddSingleton(sp => new SignInPostureSource(sp.GetRequiredService<IOptions<AuthOptions>>()));
        services.AddSingleton<AccessTokenValidator>();
        services.TryAddSingleton<Neti.Abstractions.Audit.AuditThrottle>();
        services.AddSingleton<ClientRegistry>();
        services.AddSingleton<ClientMetadataResolver>();
        services.AddSingleton<ClientResolver>();
        services.AddSingleton(sp => new ClientNames(sp.GetRequiredService<ClientResolver>()));
        services.AddHttpClient(nameof(EntraGroupNames)).ConfigureHttpClient(c => c.Timeout = TimeSpan.FromSeconds(10));
        services.AddSingleton(sp => new EntraGroupNames(sp.GetRequiredService<IHttpClientFactory>(), sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<ProviderRegistry>()));
        services.AddSingleton(sp => new EntraDirectory(sp.GetRequiredService<IHttpClientFactory>(), sp.GetRequiredService<ProviderRegistry>(),
            sp.GetRequiredService<EntraGroupNames>(), sp.GetRequiredService<EntraPermissions>()));
        services.AddSingleton(sp => new EntraPermissions(sp.GetRequiredService<IHttpClientFactory>(), sp.GetRequiredService<ProviderRegistry>(),
            sp.GetRequiredService<EntraGroupNames>(), sp.GetRequiredService<IOptions<AuthOptions>>().Value, sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<ClientAuthenticator>();
        services.AddModuleDbContext<AuthDbContext>(configuration, AuthDbContext.Schema);
        services.AddSingleton(sp => new DynamicProviders(
            sp.GetRequiredService<IDbContextFactory<AuthDbContext>>(), sp.GetRequiredService<ISecretProtector>(),
            sp.GetRequiredService<Microsoft.AspNetCore.Authentication.IAuthenticationSchemeProvider>(),
            sp.GetRequiredService<IOptionsMonitorCache<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>>(),
            sp.GetRequiredService<IOptions<AuthOptions>>(), sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<DynamicProviders>>()));
        services.AddSingleton<IConfigureOptions<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>, DynamicOidcOptions>();
        services.TryAddEnumerable(ServiceDescriptor.Singleton<IPostConfigureOptions<Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectOptions>,
            Microsoft.AspNetCore.Authentication.OpenIdConnect.OpenIdConnectPostConfigureOptions>());
        services.AddHostedService<DynamicProvidersLoader>();
        services.AddSingleton(sp => new AuthProviderStore(
            sp.GetRequiredService<ISecretProtector>(), sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<ISignInProviderStore, SignInProviderStore>();
        services.AddSingleton<ProviderRegistry>();
        services.AddSingleton<ISignInProviders, SignInProviders>();
        services.AddSingleton<TokenIssuer>();
        services.AddSingleton(sp => new SessionRevoker(sp.GetRequiredService<ITokenStore>(),
            sp.GetRequiredService<Microsoft.Extensions.Caching.Hybrid.HybridCache>(), sp.GetRequiredService<ProviderRegistry>(),
            sp.GetRequiredService<IDbContextFactory<AuthDbContext>>(), sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<IOptions<AuthOptions>>().Value));
        services.AddHttpClient(SafeHttp.ClientName)
            .ConfigurePrimaryHttpMessageHandler(SafeHttp.CreateHandler);

        services.Configure<RateLimiterOptions>(o => {
            o.AddPolicy(RateLimitPolicy, http => PerCaller(http, 60));
            o.AddPolicy(RegisterRateLimitPolicy, http => PerCaller(http, 10));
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
                o.Events.OnValidatePrincipal = RejectSignedOutAsync;
            });
        }
        services.AddSingleton<Microsoft.AspNetCore.Authorization.IAuthorizationHandler, PermissionHandler>();
        var authorization = services.AddAuthorizationBuilder();
        foreach (var permission in NetiPermissions.All) {
            authorization.AddPolicy(NetiPermissions.Policy(permission.Name), policy => policy
                .AddAuthenticationSchemes(WebSignIn.Admin.Scheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new PermissionRequirement(permission.Name)));
        }
        authorization
            .AddPolicy(NetiAuthorization.McpPolicy, policy => policy
                .AddAuthenticationSchemes(NetiBearerHandler.SchemeName)
                .RequireAuthenticatedUser()
                .RequireClaim(NetiClaims.Scope, AuthOptions.McpScope))
            .AddPolicy(NetiAuthorization.AdminPolicy, policy => policy
                .AddAuthenticationSchemes(WebSignIn.Admin.Scheme)
                .RequireAuthenticatedUser()
                .AddRequirements(new PermissionRequirement(null)))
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

        PublishMetadata.Map(endpoints, authorizeAvailable: true);
        IssueToken.Map(endpoints);
        RevokeToken.Map(endpoints);
        if (_settings.Registration.Enabled) {
            RegisterClient.Map(endpoints);
        }
        WebSignIn.Admin.Map(endpoints, RateLimitPolicy, NetiAuthorization.AdminPolicy, _devSignIn);
        FirstTimeSetup.Map(endpoints, RateLimitPolicy, RegisterRateLimitPolicy);
        TestProvider.Map(endpoints);
        WebSignIn.Account.Map(endpoints, RateLimitPolicy, NetiAuthorization.AccountPolicy, _devSignIn);
        Authorize.Map(endpoints, _devSignIn);
    }

    /// <summary>An OAuth form POST: anonymous, no antiforgery (clients authenticate otherwise), rate limited.</summary>
    internal static void FormPost(RouteHandlerBuilder endpoint) =>
        endpoint.AllowAnonymous().DisableAntiforgery().RequireRateLimiting(RateLimitPolicy);

    private static async Task RejectSignedOutAsync(Microsoft.AspNetCore.Authentication.Cookies.CookieValidatePrincipalContext context) {
        var subject = context.Principal?.FindFirst(NetiClaims.Subject)?.Value;
        if (subject is null || !long.TryParse(context.Principal!.FindFirst(NetiClaims.AuthTime)?.Value, out var seconds)) {
            return;
        }
        var sessions = context.HttpContext.RequestServices.GetRequiredService<SessionRevoker>();
        if (!await sessions.IsCurrentAsync(subject, DateTimeOffset.FromUnixTimeSeconds(seconds), context.HttpContext.RequestAborted).ConfigureAwait(false)) {
            context.RejectPrincipal();
            await Microsoft.AspNetCore.Authentication.AuthenticationHttpContextExtensions.SignOutAsync(context.HttpContext, context.Scheme.Name).ConfigureAwait(false);
        }
    }

    private static RateLimitPartition<string> PerCaller(HttpContext http, int permitsPerMinute) =>
        RateLimitPartition.GetFixedWindowLimiter(
            RateLimitKeys.For(http),
            _ => new FixedWindowRateLimiterOptions {
                PermitLimit = RateLimitKeys.Limit(http, permitsPerMinute),
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0,
            });
}
