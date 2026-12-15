using System.Diagnostics;
using Microsoft.Extensions.DependencyInjection;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Gateway;

internal static class ToolCallAudit {
    public const string Action = "mcp.tool.call";

    public static McpRequestHandler<CallToolRequestParams, CallToolResult> Filter(
        McpRequestHandler<CallToolRequestParams, CallToolResult> next) =>
        async (context, cancellationToken) => {
            var services = context.Services ?? context.Server.Services
                ?? throw new InvalidOperationException("MCP request has no service provider.");
            var audit = services.GetRequiredService<IAuditWriter>();
            var started = Stopwatch.GetTimestamp();
            var outcome = AuditOutcome.Failure;
            string? reason = null;
            try {
                var result = await next(context, cancellationToken).ConfigureAwait(false);
                outcome = result.IsError == true ? AuditOutcome.Failure : AuditOutcome.Success;
                reason = result.IsError == true ? "tool_error" : null;
                return result;
            } catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) {
                reason = "cancelled";
                throw;
            } catch (Exception ex) {
                reason = ex.GetType().Name;
                throw;
            } finally {
                await audit.WriteAsync(new AuditEvent {
                    Action = Action,
                    Outcome = outcome,
                    Actor = context.User?.FindFirst(NetiClaims.Subject)?.Value,
                    ActorName = context.User?.FindFirst(NetiClaims.Name)?.Value,
                    ClientId = context.User?.FindFirst(NetiClaims.ClientId)?.Value,
                    Target = context.Params?.Name,
                    Duration = Stopwatch.GetElapsedTime(started),
                    Reason = reason,
                }, CancellationToken.None).ConfigureAwait(false);
            }
        };
}
