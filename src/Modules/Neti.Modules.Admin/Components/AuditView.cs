using Neti.Abstractions.Audit;
using System.Globalization;
using Neti.Modules.Audit.Contracts;

namespace Neti.Modules.Admin.Components;

internal static class AuditView {
    /// <summary>Reasons the gateway records while a call waits for, or is withdrawn from, an approval; not refusals.</summary>
    public static readonly IReadOnlyList<string> ApprovalHolds = ["approval_pending", "approval_cancelled", "approval_withdrawn", "input_requested"];

    public static bool IsHold(AuditEntry entry) => entry.Outcome == AuditOutcome.Denied && entry.Reason is { } reason && ApprovalHolds.Contains(reason);

    public static string When(DateTimeOffset at) => NetiTime.Seconds(at);

    private static readonly Dictionary<string, string> Codes = new(StringComparer.Ordinal) {
        ["approval_pending"] = "Held until it's confirmed or approved",
        ["approval_cancelled"] = "Cancelled by the person who made the call",
        ["input_requested"] = "The MCP server asked the person a question first; the call runs again with their answer",
        ["approval_refused"] = "Refused before approval: too large to review, or too many requests waiting",
        ["approval_withdrawn"] = "Withdrawn by the person who made the call",
        ["approval_denied"] = "An approver denied this call",
        ["approval_revoked"] = "Its approval was revoked",
        ["approval_expired"] = "Its approval expired before it was used",
        ["approval_unusable"] = "Its approval couldn't be used; ask for a new one",
        ["tool_error"] = "The tool reported an error; see the server's own logs",
        ["server_unavailable"] = "The MCP server didn't respond; check it on MCP servers",
        ["server_disconnected"] = "The connection was lost before the MCP server answered; the tool may have run",
        ["result_too_large"] = "The tool ran, but its answer was larger than Neti passes on",
        ["server_not_allowed"] = "This person's groups don't include the server",
        ["unknown_tool"] = "No such tool, or its server is disabled or deleted",
        ["connection_required"] = "They haven't connected their account at this server yet, or it needs reconnecting",
        ["user_required"] = "The tool acts as the signed-in person, and the session had none",
        ["prompt_security_blocked"] = "Prompt security blocked the arguments, so the tool didn't run",
        ["prompt_security_result_blocked"] = "The tool ran, but prompt security withheld its result",
        ["tool_not_offered"] = "The tool isn't offered on this server",
        ["tool_retired"] = "The tool was retired",
        ["permission_missing"] = "They don't hold the permission this needs",
        ["not_administrator"] = "Signed in, but has no admin role",
        ["email_domain_not_allowed"] = "Their email domain isn't allowed for this provider",
        ["dev_password_mismatch"] = "Wrong dev sign-in passphrase",
        ["unknown_token"] = "The access token wasn't recognised",
        ["unknown_client"] = "Neti doesn't know this AI client, or refused its metadata document",
        ["invalid_client"] = "The AI client's credentials were rejected",
    };

    /// <summary>A plain sentence for a known reason code, so people don't have to read codes.</summary>
    public static string? Meaning(string? reason) {
        if (string.IsNullOrWhiteSpace(reason)) {
            return null;
        }
        var code = reason.Split(' ', 2)[0].TrimEnd(':');
        if (Codes.TryGetValue(code, out var meaning)) {
            return meaning;
        }
        return code.StartsWith("missing_claim:", StringComparison.Ordinal) ? $"The sign-in didn't include the {code["missing_claim:".Length..]} claim" : null;
    }

    /// <summary>A reason of only key=value pairs reads as its values; anything else is shown as written.</summary>
    public static string? Reason(string? reason) {
        if (string.IsNullOrWhiteSpace(reason)) {
            return null;
        }
        var parts = reason.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return parts.Length > 1 && parts.All(p => p.IndexOf('=') is > 0 and var i && i < p.Length - 1)
            ? string.Join(" · ", parts.Select(p => p[(p.IndexOf('=') + 1)..]))
            : reason;
    }

    public static string? ShortClient(string? client) => client is { Length: > 18 } c ? c[..16] + "…" : client;

    public static string? Duration(AuditEntry e) => e.DurationMs?.ToString("0.#", CultureInfo.InvariantCulture) is { } ms ? $"{ms} ms" : null;
}
