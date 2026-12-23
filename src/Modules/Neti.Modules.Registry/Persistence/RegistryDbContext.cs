using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Modules.Registry.Contracts;
using Neti.Persistence;

namespace Neti.Modules.Registry;

internal sealed class McpServerRecord {
    public Guid Id { get; set; }

    public string Name { get; set; } = "";

    public string? DisplayName { get; set; }

    public string Url { get; set; } = "";

    public bool Enabled { get; set; } = true;

    public string AuthMode { get; set; } = AuthModes.None;

    public string? OAuthIssuer { get; set; }

    public string? OAuthClientId { get; set; }

    /// <summary>Encrypted with <see cref="Neti.Abstractions.Security.ISecretProtector"/>, bound to the server id.</summary>
    public string? OAuthClientSecret { get; set; }

    public string? OAuthScopes { get; set; }

    public string? OAuthTokenEndpoint { get; set; }

    public string? OAuthAudience { get; set; }

    public string? ApiKeyHeader { get; set; }

    /// <summary>Encrypted with <see cref="Neti.Abstractions.Security.ISecretProtector"/>, bound to the server id.</summary>
    public string? ApiKey { get; set; }

    public DateTimeOffset CreatedAt { get; set; }

    public DateTimeOffset UpdatedAt { get; set; }

    public string? UpdatedBy { get; set; }

    public uint Version { get; set; }
}

internal static class AuthModes {
    public const string None = "none";
    public const string OAuth = "oauth";
    public const string ApiKey = "apikey";
    public const string ClientCredentials = "clientcreds";

    public static string From(McpAuthMode mode) => mode switch {
        McpAuthMode.OAuth => OAuth,
        McpAuthMode.ApiKey => ApiKey,
        McpAuthMode.ClientCredentials => ClientCredentials,
        _ => None,
    };

    public static McpAuthMode Parse(string value) => value switch {
        OAuth => McpAuthMode.OAuth,
        ApiKey => McpAuthMode.ApiKey,
        ClientCredentials => McpAuthMode.ClientCredentials,
        _ => McpAuthMode.None,
    };
}

/// <summary>The Registry module's database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class RegistryDbContext(DbContextOptions<RegistryDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "registry";

    internal DbSet<McpServerRecord> McpServers => Set<McpServerRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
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
            e.Property(x => x.AuthMode).HasColumnName("auth_mode").HasMaxLength(16).HasDefaultValue(AuthModes.None);
            e.Property(x => x.OAuthIssuer).HasColumnName("oauth_issuer").HasMaxLength(2048);
            e.Property(x => x.OAuthClientId).HasColumnName("oauth_client_id").HasMaxLength(2048);
            e.Property(x => x.OAuthClientSecret).HasColumnName("oauth_client_secret");
            e.Property(x => x.OAuthScopes).HasColumnName("oauth_scopes").HasMaxLength(1024);
            e.Property(x => x.OAuthTokenEndpoint).HasColumnName("oauth_token_endpoint").HasMaxLength(2048);
            e.Property(x => x.OAuthAudience).HasColumnName("oauth_audience").HasMaxLength(2048);
            e.Property(x => x.ApiKeyHeader).HasColumnName("api_key_header").HasMaxLength(64);
            e.Property(x => x.ApiKey).HasColumnName("api_key");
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
