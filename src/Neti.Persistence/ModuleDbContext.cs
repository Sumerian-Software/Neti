using Microsoft.EntityFrameworkCore;
using Wolverine.EntityFrameworkCore;

namespace Neti.Persistence;

/// <summary>
/// Base for every module DbContext: maps Wolverine's message tables so integration events a module publishes are saved
/// in the same transaction as the change that raised them.
/// </summary>
public abstract class ModuleDbContext : DbContext {
    /// <summary>The schema Wolverine keeps its inbox and outbox in.</summary>
    public const string MessagingSchema = "wolverine";

    private readonly bool _memory;

    /// <inheritdoc />
    protected ModuleDbContext(DbContextOptions options) : base(options) =>
        _memory = options?.Extensions.Any(e => e is MemoryModelExtension) == true;

    /// <inheritdoc />
    public override int SaveChanges(bool acceptAllChangesOnSuccess) {
        BumpVersions();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    /// <inheritdoc />
    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default) {
        BumpVersions();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    // Postgres fills row versions from xmin; memory mode's SQLite has no such column, so Neti counts them itself.
    private void BumpVersions() {
        if (!_memory) {
            return;
        }
        foreach (var entry in ChangeTracker.Entries().Where(e => e.State is EntityState.Added or EntityState.Modified)) {
            foreach (var version in entry.Properties.Where(p => p.Metadata.IsConcurrencyToken && p.Metadata.ClrType == typeof(uint))) {
                version.CurrentValue = entry.State == EntityState.Added ? 1u : (uint)version.OriginalValue! + 1;
            }
        }
    }

    /// <inheritdoc />
    protected override void ConfigureConventions(ModelConfigurationBuilder configurationBuilder) {
        base.ConfigureConventions(configurationBuilder);
        if (_memory) {
            MemoryConventions.Apply(configurationBuilder);
        }
    }

    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        if (!_memory) {
            modelBuilder.MapWolverineEnvelopeStorage(MessagingSchema);
        }
    }
}
