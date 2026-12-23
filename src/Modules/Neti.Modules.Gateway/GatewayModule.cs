using System.Reflection;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Caching.Distributed;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using ModelContextProtocol.AspNetCore;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Neti.Abstractions.Modules;
using Neti.Abstractions.Security;

namespace Neti.Modules.Gateway;

/// <summary>The MCP surface clients connect to. Backend aggregation lands here.</summary>
public sealed class GatewayModule : INetiModule {
    /// <summary>Path of the MCP endpoint.</summary>
    public const string McpPath = "/mcp";

    private bool _rateLimited;

    /// <inheritdoc />
    public string Name => "gateway";

    /// <inheritdoc />
    public void AddServices(IServiceCollection services, IConfiguration configuration) {
        var version = typeof(GatewayModule).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0.0.0";
        services.AddOptions<GatewayOptions>()
            .Bind(configuration.GetSection(GatewayOptions.Section))
            .Validate(o => o.ToolListCacheDuration > TimeSpan.Zero && o.BackendRefreshInterval > TimeSpan.Zero
                && o.UserSessionIdleTimeout > TimeSpan.Zero && o.ToolCallTimeout > TimeSpan.Zero && o.StreamKeepAliveInterval > TimeSpan.Zero && o.RequestsPerMinute >= 0
                && o.MaxRequestBytes is >= 65536 and <= 30_000_000 && o.MaxResultBytes is >= 65536 and <= 100_000_000
                && o.Title is not { Length: > 80 } && o.Instructions is not { Length: > 1500 },
                $"{GatewayOptions.Section}: durations must be positive, RequestsPerMinute 0 or more, MaxRequestBytes 65536-30000000, MaxResultBytes 65536-100000000, Title at most 80 and Instructions at most 1500 characters")
            .ValidateOnStart();
        services.TryAddSingleton(TimeProvider.System);
        _rateLimited = configuration.GetValue($"{GatewayOptions.Section}:{nameof(GatewayOptions.RequestsPerMinute)}", 600) > 0;
        services.AddSingleton<McpRateLimit>();
        services.AddSingleton<LargeRequests>();
        services.AddOptions<Microsoft.AspNetCore.RateLimiting.RateLimiterOptions>()
            .Configure<IServiceProvider>((o, sp) => o.AddPolicy(McpRateLimit.Policy, sp.GetRequiredService<McpRateLimit>()));
        services.AddSingleton<RegistryClient>();
        services.AddSingleton<ConnectionsClient>();
        services.AddSingleton<ScannerClient>();
        services.AddSingleton<AccessRules>();
        services.AddSingleton<AccessClient>();
        services.AddSingleton<AuditClient>();
        services.AddSingleton<PromptSecurityClient>();
        services.AddSingleton<ApprovalsClient>();
        services.AddSingleton<ApprovalWaiters>();
        services.AddSingleton(sp => new BackendHealth(sp.GetRequiredService<TimeProvider>()));
        services.AddSingleton<IServerHealth>(sp => sp.GetRequiredService<BackendHealth>());
        services.AddSingleton(sp => new BackendSessions(
            sp.GetRequiredService<RegistryClient>(),
            sp.GetRequiredService<RegistryClient>(),
            sp.GetRequiredService<ConnectionsClient>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILoggerFactory>(),
            sp.GetRequiredService<BackendHealth>()));

        services.AddHttpContextAccessor();
        services.AddSingleton<SignInsClient>();
        services.AddSingleton(sp => new ToolChangeStreams(
            sp.GetRequiredService<SignInsClient>(),
            sp.GetRequiredService<Microsoft.Extensions.Hosting.IHostApplicationLifetime>(),
            sp.GetRequiredService<TimeProvider>(),
            sp.GetRequiredService<Microsoft.Extensions.Options.IOptions<GatewayOptions>>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<ToolChangeStreams>>()));
        services.AddSingleton(sp => new ClientSessions(sp.GetRequiredService<ToolChangeStreams>(),
            sp.GetRequiredService<Microsoft.Extensions.Logging.ILogger<ClientSessions>>()));
        // Clients on protocol 2025-11-25 and earlier (Claude Desktop among them) only learn of new tools through a session.
#pragma warning disable MCP9006, MCPEXP002
        services.AddOptions<HttpServerTransportOptions>().Configure<IServiceProvider>((o, sp) => {
            if (sp.GetService<IDistributedCache>() is { } cache) {
                o.SessionMigrationHandler = new SessionMigration(cache, o.IdleTimeout);
            }
        });

        services.AddMcpServer(o => {
                var presentation = configuration.GetSection(GatewayOptions.Section);
                o.ServerInfo = new Implementation { Name = "neti", Version = version, Title = Blank(presentation[nameof(GatewayOptions.Title)]) };
                o.ServerInstructions = Blank(presentation[nameof(GatewayOptions.Instructions)]);
                o.Capabilities = new ServerCapabilities { Tools = new ToolsCapability { ListChanged = true } };
            })
            .WithHttpTransport(o => {
                o.SessionMode = HttpServerSessionMode.StatefulForInitializeClients;
                o.ConfigureSessionOptions = (http, options, _) => {
                    if (LeanTools.IsLeanPath(http.Request.Path)) {
                        options.ServerInstructions = options.ServerInstructions is { } own ? $"{LeanTools.Instructions}\n\n{own}" : LeanTools.Instructions;
                    }
                    return Task.CompletedTask;
                };
                o.RunSessionHandler = (http, server, ct) => http.RequestServices.GetRequiredService<ClientSessions>().RunAsync(http, server, ct);
            })
#pragma warning restore MCP9006, MCPEXP002
            .WithListToolsHandler(async (context, ct) => IsLean(context)
                ? LeanTools.List()
                : await FullListAsync(context, ct).ConfigureAwait(false))
            .WithCallToolHandler(async (context, ct) => {
                if (!IsLean(context)) {
                    return await RealCallAsync(context, context.Params!, ct).ConfigureAwait(false);
                }
                var request = context.Params!;
                switch (request.Name) {
                    case LeanTools.Search:
                        return LeanTools.SearchResult((await FullListAsync(context, ct).ConfigureAwait(false)).Tools, request.Arguments);
                    case LeanTools.Describe:
                        return LeanTools.DescribeResult((await FullListAsync(context, ct).ConfigureAwait(false)).Tools, request.Arguments);
                    case LeanTools.Call or LeanTools.CallWrite:
                        var (real, refusal) = LeanTools.Unwrap((await FullListAsync(context, ct).ConfigureAwait(false)).Tools, request,
                            writeAllowed: request.Name == LeanTools.CallWrite);
                        if (real is null) {
                            return refusal!;
                        }
                        ToolCallAudit.Target(real.Name);
                        return await RealCallAsync(context, real, ct).ConfigureAwait(false);
                    default:
                        ToolCallAudit.Deny(ToolCallAudit.UnknownTool);
                        return ConnectTools.Error($"Unknown tool \"{request.Name}\".");
                }
            })
            .WithSubscriptionsListenHandler((context, ct) => {
                var http = Service<IHttpContextAccessor>(context.Services).HttpContext ?? throw new InvalidOperationException("No HTTP request.");
                return Service<ToolChangeStreams>(context.Services).ListenAsync(context, http, LeanTools.IsLeanPath(http.Request.Path), ct);
            })
            .WithRequestFilters(filters => filters.AddCallToolFilter(ToolCallAudit.Filter));
    }

    private static bool IsLean(RequestContext<ListToolsRequestParams> context) => IsLean(context.Server, context.Services);

    private static bool IsLean(RequestContext<CallToolRequestParams> context) => IsLean(context.Server, context.Services);

    private static bool IsLean(McpServer server, IServiceProvider? services) =>
        Service<ClientSessions>(services).IsLean(server)
        || (services?.GetService<IHttpContextAccessor>()?.HttpContext is { } http && LeanTools.IsLeanPath(http.Request.Path));

    private static ValueTask<ListToolsResult> FullListAsync(RequestContext<CallToolRequestParams> context, CancellationToken ct) =>
        FullListAsync(context.Services, context.User, context.Server.ClientInfo?.Name, ct);

    private static ValueTask<ListToolsResult> FullListAsync(RequestContext<ListToolsRequestParams> context, CancellationToken ct) =>
        FullListAsync(context.Services, context.User, context.Server.ClientInfo?.Name, ct);

    private static async ValueTask<ListToolsResult> FullListAsync(IServiceProvider? services, System.Security.Claims.ClaimsPrincipal? user, string? client, CancellationToken ct) {
        var result = await ListTools.HandleAsync(Service<BackendSessions>(services), Service<ConnectionsClient>(services), Service<ScannerClient>(services),
            Service<AccessRules>(services), user, client, ct).ConfigureAwait(false);
        result.Tools = [.. result.Tools, .. await NetiTools.ListAsync(services!, user, ct).ConfigureAwait(false)];
        return result;
    }

    private static ValueTask<CallToolResult> RealCallAsync(RequestContext<CallToolRequestParams> context, CallToolRequestParams request, CancellationToken ct) =>
        NetiTools.IsNeti(request.Name) ? NetiTools.CallAsync(context.Services!, context.User, request, ct) : CallTool.HandleAsync(Service<BackendSessions>(context.Services), Service<ConnectionsClient>(context.Services), Service<ScannerClient>(context.Services),
            Service<AccessRules>(context.Services), context.User, context.Server.ClientInfo?.Name, request,
            context.Server.ClientCapabilities?.Elicitation?.Url is not null, context.Server, Service<ApprovalsClient>(context.Services),
            Service<ApprovalWaiters>(context.Services), ct);

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static T Service<T>(IServiceProvider? services) where T : notnull =>
        (services ?? throw new InvalidOperationException("MCP request has no service provider.")).GetRequiredService<T>();

    /// <inheritdoc />
    public void MapEndpoints(IEndpointRouteBuilder endpoints) {
        var large = endpoints.ServiceProvider.GetRequiredService<LargeRequests>();
        foreach (var path in new[] { McpPath, McpPath + LeanTools.Suffix }) {
            var mcp = endpoints.MapMcp(path)
                .RequireAuthorization(NetiAuthorization.McpPolicy)
                .DisableAntiforgery()
                .WithMetadata(new Microsoft.AspNetCore.Mvc.RequestSizeLimitAttribute(large.MaxBytes));
            mcp.Add(endpoint => {
                var next = endpoint.RequestDelegate!;
                endpoint.RequestDelegate = http => large.InvokeAsync(http, next);
            });
            if (_rateLimited) {
                mcp.RequireRateLimiting(McpRateLimit.Policy);
            }
        }
    }
}
