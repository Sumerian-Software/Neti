using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Persistence;

namespace Neti.Modules.Approvals;

internal sealed class ApprovalRecord {
    public Guid Id { get; set; }

    public DateTimeOffset RequestedAt { get; set; }

    public string? Subject { get; set; }

    public string? PersonName { get; set; }

    public string? ClientName { get; set; }

    public Guid ServerId { get; set; }

    public string Server { get; set; } = "";

    public string Tool { get; set; } = "";

    /// <summary>Null when the tool isn't general-purpose, empty when its operation is unclear.</summary>
    public string? Operation { get; set; }

    public string QualifiedTool => $"{Server}__{ToolLabels.Label(Tool, Operation)}";

    public string ArgumentsJson { get; set; } = "{}";

    public string ArgumentsHash { get; set; } = "";

    public string? Client { get; set; }

    public RiskLevel Risk { get; set; }

    public ApprovalTier Tier { get; set; }

    public List<string> Reasons { get; set; } = [];

    public ApprovalState State { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }

    public string? DecidedBy { get; set; }

    public string? DecidedByName { get; set; }

    public DateTimeOffset? DecidedAt { get; set; }

    public string? Comment { get; set; }

    public DateTimeOffset? UsedAt { get; set; }

    public string? RevokedBy { get; set; }

    public string? RevokedByName { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public string? RevokeComment { get; set; }

    public string? RequesterReason { get; set; }

    public Guid? StandingId { get; set; }

    public DateTimeOffset? NotifiedAt { get; set; }
}

internal sealed class SettingsRecord {
    public int Id { get; set; } = 1;

    public ApprovalMode Mode { get; set; } = ApprovalMode.Monitor;

    public ApprovalTier MediumTier { get; set; } = ApprovalTier.Requester;

    public ApprovalTier HighTier { get; set; } = ApprovalTier.SecondPerson;

    public int BulkMedium { get; set; } = 10;

    public int BulkHigh { get; set; } = 50;

    public int HoldSeconds { get; set; } = 180;

    public int ValidHours { get; set; } = 24;

    public int UseHours { get; set; } = 1;

    public DateTimeOffset? ChangedAt { get; set; }

    public string? ChangedBy { get; set; }
}

internal sealed class ToolRuleRecord {
    public Guid ServerId { get; set; }

    public string Tool { get; set; } = "";

    public string Server { get; set; } = "";

    public ToolApprovalRule Rule { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";
}

/// <summary>Kept apart from tool_rules, so a node that doesn't know about conditions never applies one to the whole tool.</summary>
internal sealed class ConditionalRuleRecord {
    public Guid Id { get; set; }

    public Guid ServerId { get; set; }

    public string Server { get; set; } = "";

    public string Tool { get; set; } = "";

    public ToolApprovalRule Rule { get; set; }

    public string Conditions { get; set; } = "{}";

    public RuleConditions Parsed => System.Text.Json.JsonSerializer.Deserialize<RuleConditions>(Conditions)!;

    public bool CoversHigh { get; set; }

    public Guid? FromRequest { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";
}

internal sealed class StandingApprovalRecord {
    public Guid Id { get; set; }

    public Guid ServerId { get; set; }

    public string Server { get; set; } = "";

    /// <summary>The tool, or its label with one operation. Kept in one column so a node that doesn't know about operations never matches it.</summary>
    public string Tool { get; set; } = "";

    /// <summary>Null for everyone. For a group it names the group, so a node that doesn't know about groups never takes it for everyone.</summary>
    public string? Subject { get; set; }

    public Guid? GroupId { get; set; }

    public string? PersonName { get; set; }

    public string GrantedBy { get; set; } = "";

    public string? GrantedByName { get; set; }

    public DateTimeOffset GrantedAt { get; set; }

    public Guid? FromRequest { get; set; }

    public string? Comment { get; set; }

    public DateTimeOffset? LastUsedAt { get; set; }

    public int Uses { get; set; }

    public DateTimeOffset? RevokedAt { get; set; }

    public string? RevokedBy { get; set; }

    public DateTimeOffset? ExpiresAt { get; set; }
}

internal sealed class ChannelRecord {
    public Guid Id { get; set; }

    public string Name { get; set; } = "";

    public NotificationKind Kind { get; set; }

    public bool Enabled { get; set; } = true;

    public string Settings { get; set; } = "{}";

    public string? Secret { get; set; }

    public string? ProtectedUrl { get; set; }

    public bool Approvals { get; set; } = true;

    public bool Detections { get; set; }

    public Risk MinSeverity { get; set; } = Risk.High;

    public NotificationTopics Topics => new(Approvals, Detections, MinSeverity);

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";

    public DateTimeOffset? LastSentAt { get; set; }

    public string? LastError { get; set; }
}

/// <summary>One text that was announced as blocked, and what has repeated since.</summary>
internal sealed class AlertWindowRecord {
    public string RepeatKey { get; set; } = "";

    public Guid Window { get; set; }

    public DateTimeOffset EndsAt { get; set; }

    /// <summary>A <see cref="DetectionAlert"/> covering the repeats; null when there are none.</summary>
    public string? Repeats { get; set; }

    public DetectionAlert? Earlier => Repeats is null ? null : System.Text.Json.JsonSerializer.Deserialize<DetectionAlert>(Repeats);

    public uint Version { get; set; }
}

/// <summary>The Approvals module's database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class ApprovalsDbContext(DbContextOptions<ApprovalsDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "approvals";

    internal DbSet<ApprovalRecord> Approvals => Set<ApprovalRecord>();

    internal DbSet<SettingsRecord> Settings => Set<SettingsRecord>();

    internal DbSet<ToolRuleRecord> ToolRules => Set<ToolRuleRecord>();

    internal DbSet<ConditionalRuleRecord> ConditionalRules => Set<ConditionalRuleRecord>();

    internal DbSet<ChannelRecord> Channels => Set<ChannelRecord>();

    internal DbSet<AlertWindowRecord> AlertWindows => Set<AlertWindowRecord>();

    internal DbSet<StandingApprovalRecord> Standing => Set<StandingApprovalRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<ApprovalRecord>(e => {
            e.ToTable("requests");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.RequestedAt).HasColumnName("requested_at");
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.PersonName).HasColumnName("person_name").HasMaxLength(256);
            e.Property(x => x.ClientName).HasColumnName("client_name").HasMaxLength(256);
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.Server).HasColumnName("server").HasMaxLength(32);
            e.Property(x => x.Tool).HasColumnName("tool").HasMaxLength(128);
            e.Property(x => x.Operation).HasColumnName("operation").HasMaxLength(ToolOperation.MaxLength);
            e.Ignore(x => x.QualifiedTool);
            e.Property(x => x.ArgumentsJson).HasColumnName("arguments").HasColumnType("jsonb");
            e.Property(x => x.ArgumentsHash).HasColumnName("arguments_hash").HasMaxLength(64);
            e.Property(x => x.Client).HasColumnName("client").HasMaxLength(256);
            e.Property(x => x.Risk).HasColumnName("risk").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Tier).HasColumnName("tier").HasConversion<string>().HasMaxLength(16);
            e.PrimitiveCollection(x => x.Reasons).HasColumnName("reasons");
            e.Property(x => x.State).HasColumnName("state").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.DecidedBy).HasColumnName("decided_by").HasMaxLength(300);
            e.Property(x => x.DecidedByName).HasColumnName("decided_by_name").HasMaxLength(256);
            e.Property(x => x.DecidedAt).HasColumnName("decided_at");
            e.Property(x => x.Comment).HasColumnName("comment").HasMaxLength(1000);
            e.Property(x => x.UsedAt).HasColumnName("used_at");
            e.Property(x => x.RevokedBy).HasColumnName("revoked_by").HasMaxLength(300);
            e.Property(x => x.RevokedByName).HasColumnName("revoked_by_name").HasMaxLength(256);
            e.Property(x => x.RevokedAt).HasColumnName("revoked_at");
            e.Property(x => x.RevokeComment).HasColumnName("revoke_comment").HasMaxLength(1000);
            e.Property(x => x.RequesterReason).HasColumnName("requester_reason").HasMaxLength(500);
            e.Property(x => x.StandingId).HasColumnName("standing_id");
            e.Property(x => x.NotifiedAt).HasColumnName("notified_at");
            e.HasIndex(x => new { x.ArgumentsHash, x.State });
            e.HasIndex(x => new { x.State, x.ExpiresAt });
            e.HasIndex(x => x.RequestedAt);
        });
        modelBuilder.Entity<SettingsRecord>(e => {
            e.ToTable("settings");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            e.Property(x => x.Mode).HasColumnName("mode").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.MediumTier).HasColumnName("medium_tier").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.HighTier).HasColumnName("high_tier").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.BulkMedium).HasColumnName("bulk_medium");
            e.Property(x => x.BulkHigh).HasColumnName("bulk_high");
            e.Property(x => x.HoldSeconds).HasColumnName("hold_seconds");
            e.Property(x => x.ValidHours).HasColumnName("valid_hours");
            e.Property(x => x.UseHours).HasColumnName("use_hours").HasDefaultValue(1);
            e.Property(x => x.ChangedAt).HasColumnName("changed_at");
            e.Property(x => x.ChangedBy).HasColumnName("changed_by").HasMaxLength(256);
        });
        modelBuilder.Entity<ToolRuleRecord>(e => {
            e.ToTable("tool_rules");
            e.HasKey(x => new { x.ServerId, x.Tool });
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.Tool).HasColumnName("tool").HasMaxLength(128);
            e.Property(x => x.Server).HasColumnName("server").HasMaxLength(32);
            e.Property(x => x.Rule).HasColumnName("rule").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
        });
        modelBuilder.Entity<ConditionalRuleRecord>(e => {
            e.ToTable("conditional_rules");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.Server).HasColumnName("server").HasMaxLength(32);
            e.Property(x => x.Tool).HasColumnName("tool").HasMaxLength(128);
            e.Property(x => x.Rule).HasColumnName("rule").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Conditions).HasColumnName("conditions").HasColumnType("jsonb");
            e.Ignore(x => x.Parsed);
            e.Property(x => x.CoversHigh).HasColumnName("covers_high");
            e.Property(x => x.FromRequest).HasColumnName("from_request");
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.HasIndex(x => new { x.ServerId, x.Tool });
        });
        modelBuilder.Entity<StandingApprovalRecord>(e => {
            e.ToTable("standing");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.Server).HasColumnName("server").HasMaxLength(32);
            e.Property(x => x.Tool).HasColumnName("tool").HasMaxLength(400);
            e.Property(x => x.GroupId).HasColumnName("group_id");
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.PersonName).HasColumnName("person_name").HasMaxLength(256);
            e.Property(x => x.GrantedBy).HasColumnName("granted_by").HasMaxLength(300);
            e.Property(x => x.GrantedByName).HasColumnName("granted_by_name").HasMaxLength(256);
            e.Property(x => x.GrantedAt).HasColumnName("granted_at");
            e.Property(x => x.FromRequest).HasColumnName("from_request");
            e.Property(x => x.Comment).HasColumnName("comment").HasMaxLength(1000);
            e.Property(x => x.LastUsedAt).HasColumnName("last_used_at");
            e.Property(x => x.Uses).HasColumnName("uses");
            e.Property(x => x.RevokedAt).HasColumnName("revoked_at");
            e.Property(x => x.RevokedBy).HasColumnName("revoked_by").HasMaxLength(300);
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => new { x.ServerId, x.Tool, x.Subject }).HasFilter("revoked_at IS NULL");
        });
        modelBuilder.Entity<AlertWindowRecord>(e => {
            e.ToTable("alert_windows");
            e.HasKey(x => x.RepeatKey);
            e.Property(x => x.RepeatKey).HasColumnName("repeat_key").HasMaxLength(64);
            e.Property(x => x.Window).HasColumnName("window_id");
            e.Property(x => x.EndsAt).HasColumnName("ends_at");
            e.Property(x => x.Repeats).HasColumnName("repeats").HasColumnType("jsonb");
            e.Ignore(x => x.Earlier);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<ChannelRecord>(e => {
            e.ToTable("channels");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(100);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.Kind).HasColumnName("kind").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.Settings).HasColumnName("settings").HasColumnType("jsonb");
            e.Property(x => x.Secret).HasColumnName("secret");
            e.Property(x => x.ProtectedUrl).HasColumnName("protected_url");
            e.Property(x => x.Approvals).HasColumnName("approvals").HasDefaultValue(true).HasSentinel(true);
            e.Property(x => x.Detections).HasColumnName("detections").HasDefaultValue(false);
            e.Property(x => x.MinSeverity).HasColumnName("min_severity").HasConversion<string>().HasMaxLength(16)
                .HasDefaultValue(Risk.High).HasSentinel(Risk.High);
            e.Ignore(x => x.Topics);
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.LastSentAt).HasColumnName("last_sent_at");
            e.Property(x => x.LastError).HasColumnName("last_error").HasMaxLength(1000);
        });
    }
}

/// <summary>Opens the module's database outside Wolverine handlers. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class ApprovalsStore {
    private readonly IDbContextFactory<ApprovalsDbContext> _databases;

    internal ApprovalsStore(IDbContextFactory<ApprovalsDbContext> databases, TimeProvider time) {
        _databases = databases;
        Time = time;
    }

    internal TimeProvider Time { get; }

    internal Task<ApprovalsDbContext> OpenAsync(CancellationToken cancellationToken) => _databases.CreateDbContextAsync(cancellationToken);
}

internal sealed class ApprovalsDesignTimeFactory : IDesignTimeDbContextFactory<ApprovalsDbContext> {
    public ApprovalsDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<ApprovalsDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<ApprovalsDbContext>(), "Host=localhost;Database=neti", ApprovalsDbContext.Schema).Options);
}
