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
        builder.Services.Configure<ForwardedHeadersOptions>(o =>
            o.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto);

        foreach (var module in NetiModules.All) {
            module.AddServices(builder.Services, builder.Configuration);
        }

        builder.UseNetiMessaging();
        configure?.Invoke(builder);

        var app = builder.Build();
        app.UseForwardedHeaders();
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
