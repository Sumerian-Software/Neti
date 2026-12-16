using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>What every settings command shares: validating a reason, auditing, and telling every node to reload.</summary>
internal static class SettingsChanges {
    public const int MaxReason = 500;

    public static string? Clean(string? reason) => string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();

    public static string? InvalidReason(string? reason, bool required) =>
        reason is { Length: > MaxReason } ? $"The reason can be at most {MaxReason} characters."
        : required && reason is null ? "Give a reason: it is recorded with your name."
        : null;

    public static async Task AuditAsync(IAuditWriter audit, string action, ScanActor actor, string target, string? reason, CancellationToken ct) =>
        await audit.WriteAsync(new AuditEvent {
            Action = action,
            Outcome = AuditOutcome.Success,
            Actor = actor.Subject,
            ActorName = actor.Name,
            Target = target,
            Reason = reason,
        }, ct).ConfigureAwait(false);

    public static async Task ChangedAsync(IAuditWriter audit, IMessageContext messaging, string action, ScanActor actor, string target,
        string? reason, CancellationToken ct) {
        await AuditAsync(audit, action, actor, target, reason, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
    }

    public static string History(DateTimeOffset at, string text) =>
        at.ToString("O", System.Globalization.CultureInfo.InvariantCulture) + "\t" + text;

    public static string Who(ScanActor actor) => actor.Name ?? actor.Subject;

    public static string Label(DetectionStatus status) => status == DetectionStatus.FalsePositive ? "False positive" : status.ToString();
}
