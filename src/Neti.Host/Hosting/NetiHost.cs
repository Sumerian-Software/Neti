using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Neti.Host.Messaging;
using Neti.Persistence;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;

namespace Neti.Host.Hosting;

internal static partial class NetiHost {
    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null) {
        var builder = WebApplication.CreateBuilder(args);
        builder.Configuration.AddNetiSecretFiles();
        SecurityLevels.AddSecurityLevelDefaults(builder.Configuration, builder.Configuration);

        builder.UseNetiLogging();
        builder.Services.AddHostedService<MigrateOnStartup>();
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddHealthChecks();
        builder.Services.AddNetiRedis(builder.Configuration);
        builder.Services.AddNetiDataProtection(builder.Configuration);
        builder.Services.AddNetiCaching(builder.Configuration);
        builder.Services.AddNetiSecrets(builder.Configuration);
        builder.Services.AddProblemDetails();
        builder.Services.AddRateLimiter(o => o.RejectionStatusCode = StatusCodes.Status429TooManyRequests);
        builder.Services.AddOptions<SharedNetworkOptions>().Bind(builder.Configuration.GetSection("Neti:RateLimits"))
            .Validate(o => o.SharedNetworks.All(n => System.Net.IPNetwork.TryParse(n, out _)), "Neti:RateLimits:SharedNetworks has an entry that isn't a CIDR range.")
            .ValidateOnStart();
        builder.Services.AddOptions<NetworkOptions>().Bind(builder.Configuration.GetSection(NetworkOptions.Section))
            .Validate(o => o.All.All(n => System.Net.IPNetwork.TryParse(n, out _)), "Neti:Network has an allowed network that isn't a CIDR range.")
            .ValidateOnStart();
        builder.Services.AddSingleton<NetworkAllowlist>();
        builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = TimeSpan.FromSeconds(30));
        builder.Services.Configure<ForwardedHeadersOptions>(o => {
            o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
            foreach (var proxy in builder.Configuration.GetSection("Neti:ForwardedHeaders:KnownProxies").Get<string[]>() ?? []) {
                o.KnownProxies.Add(System.Net.IPAddress.Parse(proxy));
            }
            foreach (var network in builder.Configuration.GetSection("Neti:ForwardedHeaders:KnownNetworks").Get<string[]>() ?? []) {
                o.KnownIPNetworks.Add(System.Net.IPNetwork.Parse(network));
            }
        });

        foreach (var module in NetiModules.All) {
            module.AddServices(builder.Services, builder.Configuration);
        }

        builder.UseNetiMessaging();
        configure?.Invoke(builder);

        var app = builder.Build();
        if (NetiStorage.IsMemory(app.Configuration)) {
            LogMemoryMode(app.Logger);
            app.Lifetime.ApplicationStopped.Register(NetiStorage.DeleteMemoryDatabase);
        }
        app.UseForwardedHeaders();
        app.Use(static (context, next) => {
            AuditContext.ClientIp = context.Connection.RemoteIpAddress is null ? null : RateLimitKeys.ClientIp(context);
            return next(context);
        });
        var allowlist = app.Services.GetRequiredService<NetworkAllowlist>();
        app.Use((context, next) => allowlist.InvokeAsync(context, next));
        app.Use(static (context, next) => {
            context.Response.Headers.XContentTypeOptions = "nosniff";
            if (context.Request.Path.StartsWithSegments("/admin") || context.Request.Path.StartsWithSegments("/account")) {
                context.Response.Headers.XFrameOptions = "DENY";
                context.Response.OnStarting(static state => {
                    var response = (HttpResponse)state;
                    if (!response.Headers.ContainsKey("Content-Security-Policy")) {
                        response.Headers.ContentSecurityPolicy = "frame-ancestors 'none'";
                    }
                    return Task.CompletedTask;
                }, context.Response);
            }
            return next(context);
        });
        app.UseExceptionHandler(new ExceptionHandlerOptions {
            StatusCodeSelector = error => error is BadHttpRequestException refused ? refused.StatusCode : StatusCodes.Status500InternalServerError,
        });
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseAntiforgery();
        app.UseRateLimiter();
        app.MapStaticAssets();

        app.MapHealthChecks("/health", new HealthCheckOptions { Predicate = _ => false }).AllowAnonymous();
        app.MapHealthChecks("/ready").AllowAnonymous();
        foreach (var module in NetiModules.All) {
            module.MapEndpoints(app);
        }
        return app;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "Memory mode: ConnectionStrings:Postgres isn't set, so servers, access, approvals, audit and setup last only until Neti stops. Set it to keep them.")]
    private static partial void LogMemoryMode(ILogger logger);
}
