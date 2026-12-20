namespace Neti.Modules.PromptSecurity;

internal sealed class PromptSecurityOptions {
    public const string Section = "Neti:PromptSecurity";

    /// <summary>Detections older than this are deleted.</summary>
    public TimeSpan DetectionRetention { get; set; } = TimeSpan.FromDays(90);

    /// <summary>Fallback for a missed change broadcast: the policy is reloaded at least this often.</summary>
    public TimeSpan PolicyRefreshInterval { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Detections waiting to be written; when full, scanning waits rather than dropping them.</summary>
    public int QueueCapacity { get; set; } = 10_000;

    /// <summary>Characters kept on each side of a match in a stored excerpt.</summary>
    public int ExcerptRadius { get; set; } = 120;
}
