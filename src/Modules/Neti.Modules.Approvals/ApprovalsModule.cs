using System.Threading.RateLimiting;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Persistence;

namespace Neti.Modules.Approvals;

/// <summary>Assesses high-impact tool calls and holds them until the requester confirms or another person approves.</summary>
public sealed class ApprovalsModule : INetiModule {
    /// <inheritdoc />
    public string Name => "approvals";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        services.AddModuleDbContext<ApprovalsDbContext>(configuration, ApprovalsDbContext.Schema);
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(sp => new ApprovalsStore(sp.GetRequiredService<IDbContextFactory<ApprovalsDbContext>>(), sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton(sp => new ApprovalPolicy(sp.GetRequiredService<IDbContextFactory<ApprovalsDbContext>>(), sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<ApprovalLinks>();
        services.Configure<RateLimiterOptions>(o => o.AddPolicy(ConfirmPage.StatePolicy, http => RateLimitPartition.GetFixedWindowLimiter(
            http.User.FindFirst(NetiClaims.Subject)?.Value ?? http.Connection.RemoteIpAddress?.ToString() ?? "unknown",
            _ => new FixedWindowRateLimiterOptions { PermitLimit = 30, Window = TimeSpan.FromMinutes(1) })));
        services.AddHostedService<ExpireApprovals>();

        var allowPrivate = configuration.GetValue<bool>("Neti:Approvals:AllowPrivateNotificationTargets");
        services.AddHttpClient(NotificationSender.HttpClientName, http => {
            http.Timeout = NotificationSender.Timeout;
            http.MaxResponseContentBufferSize = NotificationSender.MaxResponseBytes;
        })
            .ConfigurePrimaryHttpMessageHandler(() => allowPrivate
                ? new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }
                : new SocketsHttpHandler {
                    AllowAutoRedirect = false,
                    UseCookies = false,
                    UseProxy = false,
                    ConnectCallback = PublicNetwork.ConnectPublicOnlyAsync,
                });
        var allowPrivateSmtp = configuration.GetValue<bool>("Neti:Approvals:AllowPrivateSmtpHost");
        services.AddSingleton(sp => new NotificationSender(
            sp.GetRequiredService<IHttpClientFactory>(), sp.GetRequiredService<ISecretProtector>(), sp.GetRequiredService<TimeProvider>(), allowPrivateSmtp));
    }

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) => ConfirmPage.Map(endpoints);
}
