using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ModelContextProtocol.Protocol;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>The MCP surface clients connect to. Backend aggregation lands here.</summary>
public sealed class GatewayModule : INetiModule {
    /// <summary>Path of the MCP endpoint.</summary>
    public const string McpPath = "/mcp";

    /// <inheritdoc />
    public string Name => "gateway";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        var version = typeof(GatewayModule).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        services.AddOptions<GatewayOptions>()
            .Bind(configuration.GetSection(GatewayOptions.Section))
            .Validate(o => o.ToolListCacheDuration > TimeSpan.Zero && o.BackendRefreshInterval > TimeSpan.Zero
                && o.UserSessionIdleTimeout > TimeSpan.Zero,
                $"{GatewayOptions.Section}: durations must be positive")
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        services.AddSingleton(sp => new BackendSessions(
            sp.GetRequiredService<IMcpServerDirectory>(),
            sp.GetRequiredService<IMcpServerSecrets>(),
            sp.GetRequiredService<IUserConnections>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>()));

        services.AddMcpServer(o => o.ServerInfo = new Implementation { Name = "neti", Version = version })
            .WithHttpTransport()
            .WithListToolsHandler((context, ct) => ListTools.HandleAsync(
                Service<BackendSessions>(context.Services), Service<IUserConnections>(context.Services), context.User, ct))
            .WithCallToolHandler((context, ct) => CallTool.HandleAsync(
                Service<BackendSessions>(context.Services), Service<IUserConnections>(context.Services), context.User, context.Params!,
                context.Server.ClientCapabilities?.Elicitation?.Url is not null, ct))
            .WithRequestFilters(filters => filters.AddCallToolFilter(ToolCallAudit.Filter));
    }

    private static T Service<T>(IServiceProvider? services) where T : notnull =>
        (services ?? throw new InvalidOperationException("MCP request has no service provider.")).GetRequiredService<T>();

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        endpoints.MapMcp(McpPath)
            .RequireAuthorization(NetiAuthorization.McpPolicy)
            .DisableAntiforgery();
    }
}
