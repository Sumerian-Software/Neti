using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>What users see for a per-user server they have not connected: a connect tool, a link, or a URL elicitation.</summary>
internal static class ConnectTools {
    public const string ConnectTool = "connect";
    private static readonly JsonElement EmptySchema = JsonElement.Parse("""{"type":"object","properties":{}}""");

    public static async Task<UpstreamAccess?> AccessOrNullAsync(ConnectionsClient connections, string subject, McpServerInfo info, CancellationToken cancellationToken) {
        try {
            return await connections.GetAccessAsync(subject, info, null, cancellationToken).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return null;
        }
    }

    public static async Task<CallToolResult> ConnectionRequiredAsync(
        ConnectionsClient connections, ConnectPrompts prompts, McpServerInfo info, ConnectionState state, string tool, string subject, string? clientId,
        bool urlElicitation, CancellationToken cancellationToken) {
        var url = (await connections.ConnectUrlAsync(info, cancellationToken).ConfigureAwait(false)).ToString();
        var why = state == ConnectionState.ReconnectRequired
            ? $"Your {Display(info)} connection has expired or was revoked."
            : $"Tools of {Display(info)} act as you, and your account is not connected yet.";
        if (tool == ConnectTool) {
            return Text($"{why} Open this link in a browser to connect, then try again: {url}");
        }
        ToolCallAudit.Deny("connection_required");
        if (urlElicitation) {
            if (!prompts.TryShow(subject, info.Id, clientId)) {
                return Error($"{why} Another call has just asked for it to be connected, so \"{info.Name}{McpServerNames.ToolSeparator}{tool}\" was not run and didn't ask again. "
                    + $"Retry it once the account is connected. If the prompt was closed or missed, open this link in a browser to connect: {url}");
            }
            throw new UrlElicitationRequiredException($"{why} Connect your account, then retry.", [
                new ElicitRequestParams {
                    Mode = "url",
                    ElicitationId = Guid.NewGuid().ToString("N"),
                    Url = url,
                    Message = $"Connect your {Display(info)} account so Neti can use its tools as you.",
                },
            ]);
        }
        return Error($"{why} Open this link in a browser to connect, then retry \"{info.Name}{McpServerNames.ToolSeparator}{tool}\": {url}");
    }

    public static Tool ConnectToolFor(McpServerInfo info, ConnectionState state) => new() {
        Name = info.Name + McpServerNames.ToolSeparator + ConnectTool,
        Title = $"Connect {Display(info)}",
        Description = (state == ConnectionState.ReconnectRequired
                ? $"Your {Display(info)} connection has expired. "
                : $"{Display(info)} tools act as you and need your own account. ")
            + "Call this to get a link to open in a browser; after connecting, its tools appear here.",
        InputSchema = EmptySchema,
        Annotations = new ToolAnnotations { ReadOnlyHint = true, OpenWorldHint = false },
    };

    public static string Display(McpServerInfo info) => info.DisplayName ?? info.Name;

    public static CallToolResult Text(string message) => new() { Content = [new TextContentBlock { Text = message }] };

    public static CallToolResult Error(string message) => new() {
        IsError = true,
        Content = [new TextContentBlock { Text = message }],
    };
}
