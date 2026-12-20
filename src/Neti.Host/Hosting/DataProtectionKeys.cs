using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Persistence;

namespace Neti.Host.Hosting;

internal static class DataProtectionKeys {
    /// <summary>
    /// Keeps the keys behind sign-in cookies, antiforgery and protected state in Redis when it's configured, otherwise in
    /// Postgres, so they survive a restart. Memory mode keeps the default.
    /// </summary>
    public static IServiceCollection AddNetiDataProtection(this IServiceCollection services, IConfiguration configuration) {
        if (NetiStorage.IsMemory(configuration)) {
            return services;
        }
        services.AddModuleDbContext<KeysDbContext>(configuration, KeysDbContext.Schema);
        if (Redis.ConnectionString(configuration) is not null) {
            return services;
        }
        services.AddDataProtection().SetApplicationName("neti");
        services.AddOptions<KeyManagementOptions>().Configure<IServiceProvider>((o, sp) =>
            o.XmlRepository = new PostgresXmlRepository(sp.GetRequiredService<IDbContextFactory<KeysDbContext>>()));
        return services;
    }
}

internal sealed class DataProtectionKeyRecord {
    public int Id { get; set; }

    public string? FriendlyName { get; set; }

    public string Xml { get; set; } = "";
}

/// <summary>Data Protection's key ring when Postgres is configured without Redis.</summary>
internal sealed class KeysDbContext(DbContextOptions<KeysDbContext> options) : ModuleDbContext(options) {
    /// <summary>The schema the key ring lives in.</summary>
    public const string Schema = "dataprotection";

    internal DbSet<DataProtectionKeyRecord> Keys => Set<DataProtectionKeyRecord>();

    /// <inheritdoc />
    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<DataProtectionKeyRecord>(e => {
            e.ToTable("keys");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.FriendlyName).HasColumnName("friendly_name").HasMaxLength(256);
            e.Property(x => x.Xml).HasColumnName("xml");
        });
    }
}

internal sealed class KeysDesignTimeFactory : IDesignTimeDbContextFactory<KeysDbContext> {
    public KeysDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<KeysDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<KeysDbContext>(), "Host=localhost;Database=neti", KeysDbContext.Schema).Options);
}

internal sealed class PostgresXmlRepository(IDbContextFactory<KeysDbContext> databases) : IXmlRepository {
    public IReadOnlyCollection<XElement> GetAllElements() {
        using var db = databases.CreateDbContext();
        return [.. db.Keys.AsNoTracking().OrderBy(k => k.Id).Select(k => k.Xml).AsEnumerable().Select(XElement.Parse)];
    }

    public void StoreElement(XElement element, string friendlyName) {
        using var db = databases.CreateDbContext();
        db.Keys.Add(new DataProtectionKeyRecord { FriendlyName = friendlyName, Xml = element.ToString(SaveOptions.DisableFormatting) });
        db.SaveChanges();
    }
}
