using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Persistence;

namespace Neti.Modules.Registry;

internal sealed class McpServerRecord {
    public Guid Id { get; set; }

    public string Name { get; set; } = "";

    public string? DisplayName { get; set; }

    public string Url { get; set; } = "";

    public bool Enabled { get; set; } = true;

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }

    public uint Version { get; set; }
}

internal sealed class RegistryDbContext(DbContextOptions<RegistryDbContext> options) : DbContext(options) {
    public const string Schema = "registry";

    public DbSet<McpServerRecord> McpServers => Set<McpServerRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<McpServerRecord>(e => {
            e.ToTable("mcp_servers");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(32);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.DisplayName).HasColumnName("display_name").HasMaxLength(100);
            e.Property(x => x.Url).HasColumnName("url").HasMaxLength(2048);
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.Version).IsRowVersion();
        });
    }
}

internal sealed class RegistryDesignTimeFactory : IDesignTimeDbContextFactory<RegistryDbContext> {
    public RegistryDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<RegistryDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<RegistryDbContext>(), "Host=localhost;Database=neti", RegistryDbContext.Schema).Options);
}
