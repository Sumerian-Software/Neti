namespace Neti.Modules.Audit;

internal sealed class AuditOptions {
    public const string Section = "Neti:Audit";

    public int QueueCapacity { get; set; } = 10_000;

    public int BatchSize { get; set; } = 256;

    public IList<AuditExportOptions> Exports { get; } = [];
}
