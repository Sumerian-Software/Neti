using System.Security.Claims;
using System.Text;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using Neti.Abstractions.Security;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Runs prompt security over what passes through the gateway: arguments, results and tool descriptions.</summary>
internal static class ContentScanning {
    /// <summary>Who is calling. ClientName is what the MCP client called itself when it opened its session, if it did.</summary>
    internal sealed record Caller(string? Subject, string? Name, string? ClientId, string? ClientName) {
        public static Caller From(ClaimsPrincipal? user, string? clientName) => new(
            user?.FindFirst(NetiClaims.Subject)?.Value, user?.FindFirst(NetiClaims.Name)?.Value, user?.FindFirst(NetiClaims.ClientId)?.Value,
            clientName);
    }

    /// <summary>Scans the arguments; returns the arguments to send, or a result that refuses the call.</summary>
    public static async ValueTask<(IDictionary<string, JsonElement>? Arguments, CallToolResult? Refused)> ScanArgumentsAsync(
        ScannerClient scanner, McpServerInfo server, string tool, IDictionary<string, JsonElement>? arguments, Caller caller, CancellationToken ct) {
        if (arguments is not { Count: > 0 }) {
            return (arguments, null);
        }
        var verdict = await scanner.ScanAsync(Request(ScanPoint.ToolArguments, server, tool, ToJson(arguments), caller), ct).ConfigureAwait(false);
        if (verdict.Outcome == ScanAction.Redact && TryParseObject(verdict.Content) is { } redacted) {
            return (redacted, null);
        }
        if (verdict.Outcome is ScanAction.Block or ScanAction.Redact) {
            ToolCallAudit.Deny(ToolCallAudit.PromptSecurityBlocked);
        }
        return verdict.Outcome switch {
            ScanAction.Block => (null, ConnectTools.Error(verdict.Message ?? "Neti prompt security blocked this call.")),
            ScanAction.Redact => (null, ConnectTools.Error("Neti prompt security could not redact the arguments, so the call was refused.")),
            _ => (arguments, null),
        };
    }

    /// <summary>Scans each text block and the structured content; returns the result with redactions, or a refusal.</summary>
    public static async ValueTask<CallToolResult> ScanResultAsync(
        ScannerClient scanner, McpServerInfo server, string tool, CallToolResult result, Caller caller, CancellationToken ct) {
        foreach (var block in result.Content.OfType<TextContentBlock>()) {
            var verdict = await scanner.ScanAsync(Request(ScanPoint.ToolResult, server, tool, block.Text, caller), ct).ConfigureAwait(false);
            if (verdict.Outcome == ScanAction.Block) {
                ToolCallAudit.Deny(ToolCallAudit.PromptSecurityResultBlocked);
                return ConnectTools.Error(verdict.Message ?? "Neti prompt security blocked this result.");
            }
            block.Text = verdict.Content;
        }
        if (result.StructuredContent is { } structured) {
            var verdict = await scanner.ScanAsync(Request(ScanPoint.ToolResult, server, tool, structured.GetRawText(), caller), ct).ConfigureAwait(false);
            if (verdict.Outcome == ScanAction.Block) {
                ToolCallAudit.Deny(ToolCallAudit.PromptSecurityResultBlocked);
                return ConnectTools.Error(verdict.Message ?? "Neti prompt security blocked this result.");
            }
            if (verdict.Outcome == ScanAction.Redact) {
                try {
                    using var document = JsonDocument.Parse(verdict.Content);
                    result.StructuredContent = document.RootElement.Clone();
                } catch (JsonException) {
                    ToolCallAudit.Deny(ToolCallAudit.PromptSecurityResultBlocked);
                    return ConnectTools.Error("Neti prompt security could not redact the result, so it was withheld.");
                }
            }
        }
        return result;
    }

    /// <summary>Scans the questions a server asks the person, redacting their text; returns a refusal when one is blocked.</summary>
    public static async ValueTask<CallToolResult?> ScanQuestionAsync(
        ScannerClient scanner, McpServerInfo server, string tool, InputRequiredResult asked, Caller caller, CancellationToken ct) {
        foreach (var request in asked.InputRequests?.Values ?? []) {
            if (request.ElicitationParams is not { } form) {
                continue;
            }
            var message = await scanner.ScanAsync(Request(ScanPoint.ToolResult, server, tool, form.Message, caller), ct).ConfigureAwait(false);
            var schema = await scanner.ScanAsync(
                Request(ScanPoint.ToolResult, server, tool, JsonSerializer.Serialize(form.RequestedSchema, McpJsonUtilities.DefaultOptions), caller), ct).ConfigureAwait(false);
            if (message.Outcome == ScanAction.Block || schema.Outcome is ScanAction.Block or ScanAction.Redact) {
                ToolCallAudit.Deny(ToolCallAudit.PromptSecurityResultBlocked);
                return ConnectTools.Error(message.Message ?? schema.Message ?? "Neti prompt security blocked the server's question.");
            }
            form.Message = message.Content;
            request.Params = JsonSerializer.SerializeToElement(form, McpJsonUtilities.DefaultOptions);
        }
        return null;
    }

    /// <summary>Scans tool descriptions: a blocked tool is left out of the list, a redacted one keeps the cleaned text.</summary>
    public static async ValueTask<IEnumerable<Tool>> ScanToolsAsync(
        ScannerClient scanner, McpServerInfo server, IEnumerable<Tool> tools, Caller caller, CancellationToken ct) {
        var kept = new List<Tool>();
        foreach (var tool in tools) {
            if (string.IsNullOrEmpty(tool.Description)) {
                kept.Add(tool);
                continue;
            }
            var prefix = server.Name + McpServerNames.ToolSeparator;
            var name = tool.Name.StartsWith(prefix, StringComparison.Ordinal) ? tool.Name[prefix.Length..] : tool.Name;
            var verdict = await scanner.ScanAsync(Request(ScanPoint.ToolDescription, server, name, tool.Description, caller), ct).ConfigureAwait(false);
            if (verdict.Outcome == ScanAction.Block) {
                continue;
            }
            tool.Description = verdict.Content;
            kept.Add(tool);
        }
        return kept;
    }

    private static ScanRequest Request(ScanPoint point, McpServerInfo server, string tool, string content, Caller caller) =>
        new(point, server.Id, server.Name, tool, content, caller.Subject, caller.Name, caller.ClientId, caller.ClientName);

    private static string ToJson(IDictionary<string, JsonElement> arguments) {
        using var stream = new MemoryStream();
        using (var writer = new Utf8JsonWriter(stream)) {
            writer.WriteStartObject();
            foreach (var (name, value) in arguments) {
                writer.WritePropertyName(name);
                value.WriteTo(writer);
            }
            writer.WriteEndObject();
        }
        return Encoding.UTF8.GetString(stream.ToArray());
    }

    private static Dictionary<string, JsonElement>? TryParseObject(string json) {
        try {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.ValueKind == JsonValueKind.Object
                ? document.RootElement.EnumerateObject().ToDictionary(p => p.Name, p => p.Value.Clone(), StringComparer.Ordinal)
                : null;
        } catch (JsonException) {
            return null;
        }
    }
}
