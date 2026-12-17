using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>What every settings command shares: validating a reason, auditing, and telling every node to reload.</summary>
internal static class SettingsChanges {
    public const int MaxReason = 500;

    public static string? Clean(string? reason) => string.IsNullOrWhiteSpace(reason) ? null : reason.Trim();

    public static string? InvalidReason(string? reason, bool required) =>
        reason is { Length: > MaxReason } ? $"The reason can be at most {MaxReason} characters."
        : required && reason is null ? "Give a reason: it is recorded with your name."
        : null;

    public static string History(DateTimeOffset at, string text) =>
        at.ToString("O", System.Globalization.CultureInfo.InvariantCulture) + "\t" + text;

    public static string Who(ScanActor actor) => actor.Name ?? actor.Subject;

    public static string Label(DetectionStatus status) => status == DetectionStatus.FalsePositive ? "False positive" : status.ToString();
}
