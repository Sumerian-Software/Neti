namespace Neti.Modules.Audit;

internal sealed class AuditOptions {
    public const string Section = "Neti:Audit";

    public int QueueCapacity { get; set; } = 10_000;

    public int BatchSize { get; set; } = 256;

    public IList<AuditExportOptions> Exports { get; } = [];

    /// <summary>Days events are kept; 0 keeps them forever. At least 30, the window the database refuses to delete in.</summary>
    public int RetentionDays { get; set; }
}
