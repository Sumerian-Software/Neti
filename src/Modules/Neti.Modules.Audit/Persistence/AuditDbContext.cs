using Microsoft.EntityFrameworkCore;
using Neti.Modules.Audit.Contracts;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Persistence;

namespace Neti.Modules.Audit;

internal sealed class AuditRecord {
    public long Id { get; set; }

    public DateTimeOffset OccurredAt { get; set; }

    public string Action { get; set; } = "";

    public string Outcome { get; set; } = "";

    public string? Actor { get; set; }

    public string? ActorName { get; set; }

    public string? ClientId { get; set; }

    public string? Target { get; set; }

    public string? Reason { get; set; }

    public double? DurationMs { get; set; }

    public string? TraceId { get; set; }

    public string? ClientIp { get; set; }
}

internal sealed class AuditDestinationRecord {
    public Guid Id { get; set; }

    public string Name { get; set; } = "";

    public AuditDestinationType Type { get; set; }

    public string Url { get; set; } = "";

    public bool Enabled { get; set; } = true;

    /// <summary>The webhook signing secret, encrypted with <see cref="Neti.Abstractions.Security.ISecretProtector"/>.</summary>
    public string? Secret { get; set; }

    /// <summary>Extra request headers as JSON, encrypted with <see cref="Neti.Abstractions.Security.ISecretProtector"/>.</summary>
    public string? Headers { get; set; }

    public List<string> HeaderNames { get; set; } = [];

    public List<string> Actions { get; set; } = [];

    public bool SendHistory { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public string CreatedBy { get; set; } = "";

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";

    public uint Version { get; set; }
}

/// <summary>One exporter's position in the audit log, and which node holds its lease.</summary>
internal sealed class ExportCheckpointRecord {
    public string Exporter { get; set; } = "";

    public long EventId { get; set; }

    public long Exported { get; set; }

    public DateTimeOffset? LastSuccessAt { get; set; }

    public string? LastError { get; set; }

    public DateTimeOffset? LastErrorAt { get; set; }

    public int ConsecutiveFailures { get; set; }

    public string? Node { get; set; }

    public DateTimeOffset? NodeSince { get; set; }

    public string? Destination { get; set; }

    public DateTimeOffset? LeaseUntil { get; set; }
}

/// <summary>The Audit module's database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AuditDbContext(DbContextOptions<AuditDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "audit";

    internal DbSet<AuditRecord> Events => Set<AuditRecord>();

    internal DbSet<AuditDestinationRecord> Destinations => Set<AuditDestinationRecord>();

    internal DbSet<ExportCheckpointRecord> Checkpoints => Set<ExportCheckpointRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<AuditRecord>(e => {
            e.ToTable("events");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id").UseIdentityAlwaysColumn();
            e.Property(x => x.OccurredAt).HasColumnName("occurred_at");
            e.Property(x => x.Action).HasColumnName("action").HasMaxLength(64);
            e.Property(x => x.Outcome).HasColumnName("outcome").HasMaxLength(16);
            e.Property(x => x.Actor).HasColumnName("actor").HasMaxLength(256);
            e.Property(x => x.ActorName).HasColumnName("actor_name").HasMaxLength(256);
            e.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(512);
            e.Property(x => x.Target).HasColumnName("target").HasMaxLength(512);
            e.Property(x => x.Reason).HasColumnName("reason").HasMaxLength(1024);
            e.Property(x => x.DurationMs).HasColumnName("duration_ms");
            e.Property(x => x.TraceId).HasColumnName("trace_id").HasMaxLength(32);
            e.Property(x => x.ClientIp).HasColumnName("client_ip").HasMaxLength(64);
            e.HasIndex(x => x.OccurredAt).IsDescending();
            e.HasIndex(x => new { x.Action, x.OccurredAt }).IsDescending(false, true);
            e.HasIndex(x => new { x.Actor, x.OccurredAt }).IsDescending(false, true);
        });
        modelBuilder.Entity<AuditDestinationRecord>(e => {
            e.ToTable("destinations");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(60);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.Type).HasColumnName("type").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.Url).HasColumnName("url").HasMaxLength(2048);
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.Secret).HasColumnName("secret");
            e.Property(x => x.Headers).HasColumnName("headers");
            e.Property(x => x.HeaderNames).HasColumnName("header_names");
            e.Property(x => x.Actions).HasColumnName("actions");
            e.Property(x => x.SendHistory).HasColumnName("send_history");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(256);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<ExportCheckpointRecord>(e => {
            e.ToTable("export_checkpoints");
            e.HasKey(x => x.Exporter);
            e.Property(x => x.Exporter).HasColumnName("exporter").HasMaxLength(32);
            e.Property(x => x.EventId).HasColumnName("event_id");
            e.Property(x => x.Exported).HasColumnName("exported");
            e.Property(x => x.LastSuccessAt).HasColumnName("last_success_at");
            e.Property(x => x.LastError).HasColumnName("last_error").HasMaxLength(512);
            e.Property(x => x.LastErrorAt).HasColumnName("last_error_at");
            e.Property(x => x.ConsecutiveFailures).HasColumnName("consecutive_failures");
            e.Property(x => x.Node).HasColumnName("node").HasMaxLength(256);
            e.Property(x => x.NodeSince).HasColumnName("node_since");
            e.Property(x => x.Destination).HasColumnName("destination").HasMaxLength(512);
            e.Property(x => x.LeaseUntil).HasColumnName("lease_until");
        });
    }
}

internal sealed class AuditDesignTimeFactory : IDesignTimeDbContextFactory<AuditDbContext> {
    public AuditDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<AuditDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<AuditDbContext>(), "Host=localhost;Database=neti", AuditDbContext.Schema).Options);
}
