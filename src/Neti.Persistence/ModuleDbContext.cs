using Microsoft.EntityFrameworkCore;
using Wolverine.EntityFrameworkCore;

namespace Neti.Persistence;

/// <summary>
/// Base for every module DbContext: maps Wolverine's message tables so integration events a module publishes are saved
/// in the same transaction as the change that raised them.
/// </summary>
public abstract class ModuleDbContext(DbContextOptions options) : DbContext(options) {
    /// <summary>The schema Wolverine keeps its inbox and outbox in.</summary>
    public const string MessagingSchema = "wolverine";

    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.MapWolverineEnvelopeStorage(MessagingSchema);
    }
}
