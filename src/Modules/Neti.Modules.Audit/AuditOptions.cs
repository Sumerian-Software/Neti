namespace Neti.Modules.Audit;

internal sealed class AuditOptions {
    public const string Section = "Neti:Audit";

    public IList<AuditExportOptions> Exports { get; } = [];

    /// <summary>Days events are kept; 0 keeps them forever. At least 30, the window the database refuses to delete in.</summary>
    public int RetentionDays { get; set; }

    /// <summary>Lets destinations added in the admin reach loopback and private addresses.</summary>
    public bool AllowPrivateDestinations { get; set; }
}
