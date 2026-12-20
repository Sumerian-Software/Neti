using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Persistence;

namespace Neti.Modules.PromptSecurity;

internal sealed class SettingsRecord {
    public const int SingletonId = 1;

    public int Id { get; set; } = SingletonId;

    public ScanMode Mode { get; set; } = ScanMode.Monitor;

    public ScanFailMode FailMode { get; set; } = ScanFailMode.Refuse;

    public DateTimeOffset? ModeChangedAt { get; set; }

    public string? ModeChangedBy { get; set; }

    public string? ModeReason { get; set; }

    public uint Version { get; set; }
}

internal sealed class RuleSettingRecord {
    public string RuleId { get; set; } = "";

    public bool Enabled { get; set; }

    public Risk Severity { get; set; }

    public ScanAction Action { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }
}

internal sealed class ServerModeRecord {
    public Guid ServerId { get; set; }

    public string ServerName { get; set; } = "";

    public ScanMode Mode { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }
}

internal sealed class AllowanceRecord {
    public Guid Id { get; set; }

    public string RuleId { get; set; } = "";

    public Guid ServerId { get; set; }

    public string ServerName { get; set; } = "";

    public string Match { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }

    public string Reason { get; set; } = "";

    public string CreatedBy { get; set; } = "";

    public DateTimeOffset CreatedAt { get; set; }
}

internal sealed class DetectionRecord {
    public Guid Id { get; set; }

    public DateTimeOffset At { get; set; }

    public string? Subject { get; set; }

    public string? UserName { get; set; }

    public string? ClientId { get; set; }

    public string? ClientName { get; set; }

    public Guid ServerId { get; set; }

    public string ServerName { get; set; } = "";

    public string Tool { get; set; } = "";

    public ScanPoint Point { get; set; }

    public string RuleId { get; set; } = "";

    /// <summary>The rule's name when this was recorded, so history survives a custom rule being renamed or deleted.</summary>
    public string? RuleName { get; set; }

    public Risk Severity { get; set; }

    public ScanAction RuleAction { get; set; }

    public ScanMode Mode { get; set; }

    public ScanAction Outcome { get; set; }

    /// <summary>Content around the match; a secret match is masked.</summary>
    public string Excerpt { get; set; } = "";

    /// <summary>The matched text; masked when <see cref="Secret"/>.</summary>
    public string Match { get; set; } = "";

    public bool Secret { get; set; }

    public DetectionStatus Status { get; set; }

    public List<string> History { get; set; } = [];
}

internal sealed class CustomRuleRecord {
    public string Id { get; set; } = "";

    public string Name { get; set; } = "";

    public string? Description { get; set; }

    public CustomRuleKind Kind { get; set; }

    public string Pattern { get; set; } = "";

    public bool CheckArguments { get; set; }

    public bool CheckResults { get; set; }

    public bool CheckDescriptions { get; set; }

    public bool Enabled { get; set; } = true;

    public Risk Severity { get; set; }

    public ScanAction Action { get; set; }

    public bool Secret { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public string CreatedBy { get; set; } = "";

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";

    public uint Version { get; set; }
}

internal sealed class ScanCountRecord {
    public DateOnly Day { get; set; }

    public long Scanned { get; set; }
}

/// <summary>The PromptSecurity module's database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class PromptSecurityDbContext(DbContextOptions<PromptSecurityDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "prompt_security";

    internal DbSet<SettingsRecord> Settings => Set<SettingsRecord>();

    internal DbSet<RuleSettingRecord> RuleSettings => Set<RuleSettingRecord>();

    internal DbSet<ServerModeRecord> ServerModes => Set<ServerModeRecord>();

    internal DbSet<AllowanceRecord> Allowances => Set<AllowanceRecord>();

    internal DbSet<DetectionRecord> Detections => Set<DetectionRecord>();

    internal DbSet<ScanCountRecord> ScanCounts => Set<ScanCountRecord>();

    internal DbSet<CustomRuleRecord> CustomRules => Set<CustomRuleRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<SettingsRecord>(e => {
            e.ToTable("settings");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            e.Property(x => x.Mode).HasColumnName("mode").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.FailMode).HasColumnName("fail_mode").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.ModeChangedAt).HasColumnName("mode_changed_at");
            e.Property(x => x.ModeChangedBy).HasColumnName("mode_changed_by").HasMaxLength(256);
            e.Property(x => x.ModeReason).HasColumnName("mode_reason").HasMaxLength(500);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<RuleSettingRecord>(e => {
            e.ToTable("rule_settings");
            e.HasKey(x => x.RuleId);
            e.Property(x => x.RuleId).HasColumnName("rule_id").HasMaxLength(64);
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.Severity).HasColumnName("severity").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Action).HasColumnName("action").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
        });
        modelBuilder.Entity<ServerModeRecord>(e => {
            e.ToTable("server_modes");
            e.HasKey(x => x.ServerId);
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.ServerName).HasColumnName("server_name").HasMaxLength(32);
            e.Property(x => x.Mode).HasColumnName("mode").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
        });
        modelBuilder.Entity<AllowanceRecord>(e => {
            e.ToTable("allowances");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.RuleId).HasColumnName("rule_id").HasMaxLength(64);
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.ServerName).HasColumnName("server_name").HasMaxLength(32);
            e.Property(x => x.Match).HasColumnName("match").HasMaxLength(2000);
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.Reason).HasColumnName("reason").HasMaxLength(500);
            e.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(256);
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.HasIndex(x => new { x.RuleId, x.ServerId });
        });
        modelBuilder.Entity<DetectionRecord>(e => {
            e.ToTable("detections");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.At).HasColumnName("at");
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(256);
            e.Property(x => x.UserName).HasColumnName("user_name").HasMaxLength(256);
            e.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(256);
            e.Property(x => x.ClientName).HasColumnName("client_name").HasMaxLength(256);
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.ServerName).HasColumnName("server_name").HasMaxLength(32);
            e.Property(x => x.Tool).HasColumnName("tool").HasMaxLength(256);
            e.Property(x => x.Point).HasColumnName("point").HasConversion<string>().HasMaxLength(24);
            e.Property(x => x.RuleId).HasColumnName("rule_id").HasMaxLength(64);
            e.Property(x => x.RuleName).HasColumnName("rule_name").HasMaxLength(60);
            e.Property(x => x.Severity).HasColumnName("severity").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.RuleAction).HasColumnName("rule_action").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Mode).HasColumnName("mode").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Outcome).HasColumnName("outcome").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Excerpt).HasColumnName("excerpt").HasMaxLength(4000);
            e.Property(x => x.Match).HasColumnName("match").HasMaxLength(2000);
            e.Property(x => x.Secret).HasColumnName("secret");
            e.Property(x => x.Status).HasColumnName("status").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.History).HasColumnName("history");
            e.HasIndex(x => x.At);
            e.HasIndex(x => new { x.Status, x.At });
            e.HasIndex(x => new { x.RuleId, x.At });
            e.HasIndex(x => new { x.ServerId, x.At });
        });
        modelBuilder.Entity<CustomRuleRecord>(e => {
            e.ToTable("custom_rules");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id").HasMaxLength(64);
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(60);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.Description).HasColumnName("description").HasMaxLength(300);
            e.Property(x => x.Kind).HasColumnName("kind").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Pattern).HasColumnName("pattern").HasMaxLength(Neti.Modules.PromptSecurity.CustomRules.MaxPattern);
            e.Property(x => x.CheckArguments).HasColumnName("check_arguments");
            e.Property(x => x.CheckResults).HasColumnName("check_results");
            e.Property(x => x.CheckDescriptions).HasColumnName("check_descriptions");
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.Severity).HasColumnName("severity").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Action).HasColumnName("action").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Secret).HasColumnName("secret");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(256);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<ScanCountRecord>(e => {
            e.ToTable("scan_counts");
            e.HasKey(x => x.Day);
            e.Property(x => x.Day).HasColumnName("day");
            e.Property(x => x.Scanned).HasColumnName("scanned");
        });
    }
}

internal sealed class PromptSecurityDesignTimeFactory : IDesignTimeDbContextFactory<PromptSecurityDbContext> {
    public PromptSecurityDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<PromptSecurityDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<PromptSecurityDbContext>(), "Host=localhost;Database=neti", PromptSecurityDbContext.Schema).Options);
}
