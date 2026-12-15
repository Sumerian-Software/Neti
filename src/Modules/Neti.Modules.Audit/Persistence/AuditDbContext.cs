using Microsoft.EntityFrameworkCore;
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
}

internal sealed class AuditDbContext(DbContextOptions<AuditDbContext> options) : DbContext(options) {
    public const string Schema = "audit";

    public DbSet<AuditRecord> Events => Set<AuditRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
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
            e.HasIndex(x => x.OccurredAt).IsDescending();
            e.HasIndex(x => new { x.Action, x.OccurredAt }).IsDescending(false, true);
            e.HasIndex(x => new { x.Actor, x.OccurredAt }).IsDescending(false, true);
        });
    }
}

internal sealed class AuditDesignTimeFactory : IDesignTimeDbContextFactory<AuditDbContext> {
    public AuditDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<AuditDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<AuditDbContext>(), "Host=localhost;Database=neti", AuditDbContext.Schema).Options);
}
