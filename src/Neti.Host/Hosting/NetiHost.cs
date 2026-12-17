using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Neti.Host.Messaging;
using Neti.Persistence;

namespace Neti.Host.Hosting;

internal static class NetiHost {
    public static WebApplication Build(string[] args, Action<WebApplicationBuilder>? configure = null) {
        var builder = WebApplication.CreateBuilder(args);

        builder.UseNetiLogging();
        builder.Services.AddHostedService<MigrateOnStartup>();
        builder.Services.TryAddSingleton(TimeProvider.System);
        builder.Services.AddHealthChecks();
        builder.Services.AddNetiRedis(builder.Configuration);
        builder.Services.AddNetiCaching(builder.Configuration);
        builder.Services.AddNetiSecrets(builder.Configuration);
        builder.Services.AddProblemDetails();
        builder.Services.AddRateLimiter(o => o.RejectionStatusCode = StatusCodes.Status429TooManyRequests);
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
        app.UseForwardedHeaders();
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
        app.UseExceptionHandler();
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
}
