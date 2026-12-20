using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Persistence;

namespace Neti.Modules.Auth;

internal sealed class ProviderRecord {
    public string Name { get; set; } = "";

    public string DisplayName { get; set; } = "";

    public string Preset { get; set; } = "";

    /// <summary>The Entra tenant id, or the issuer URL for other presets.</summary>
    public string Tenant { get; set; } = "";

    public string ClientId { get; set; } = "";

    /// <summary>Encrypted with <see cref="Neti.Abstractions.Security.ISecretProtector"/>, bound to the provider name.</summary>
    public string? ClientSecret { get; set; }

    public List<string> AllowedEmailDomains { get; set; } = [];

    /// <summary>JSON array of {Claim, Values}.</summary>
    public string RequiredClaims { get; set; } = "[]";

    public bool Enabled { get; set; } = true;

    public DateTimeOffset CreatedAt { get; set; }

    public string CreatedBy { get; set; } = "";

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";

    public uint Version { get; set; }
}

internal sealed class AccessTokenRecord {
    public string Hash { get; set; } = "";

    public string? FamilyId { get; set; }

    public string? Subject { get; set; }

    public string Grant { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }
}

internal sealed class RefreshTokenRecord {
    public string Hash { get; set; } = "";

    public string FamilyId { get; set; } = "";

    public string Subject { get; set; } = "";

    public string Grant { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }

    /// <summary>Set once redeemed; the row then stays as a replay marker until this time.</summary>
    public DateTimeOffset? SpentUntil { get; set; }
}

internal sealed class RevokedFamilyRecord {
    public string FamilyId { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }
}

internal sealed class AuthorizationCodeRecord {
    public string Hash { get; set; } = "";

    public string Grant { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }
}

internal sealed class ConsentRecord {
    public string Key { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }
}

internal sealed class SignedOutRecord {
    public string Subject { get; set; } = "";

    public DateTimeOffset At { get; set; }

    public DateTimeOffset ExpiresAt { get; set; }
}

internal sealed class RegisteredClientRecord {
    public string ClientId { get; set; } = "";

    public string Client { get; set; } = "";

    public DateTimeOffset ExpiresAt { get; set; }
}

/// <summary>The Auth module's database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AuthDbContext(DbContextOptions<AuthDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "auth";

    internal DbSet<ProviderRecord> Providers => Set<ProviderRecord>();

    internal DbSet<AccessTokenRecord> AccessTokens => Set<AccessTokenRecord>();

    internal DbSet<RefreshTokenRecord> RefreshTokens => Set<RefreshTokenRecord>();

    internal DbSet<RevokedFamilyRecord> RevokedFamilies => Set<RevokedFamilyRecord>();

    internal DbSet<AuthorizationCodeRecord> AuthorizationCodes => Set<AuthorizationCodeRecord>();

    internal DbSet<ConsentRecord> Consents => Set<ConsentRecord>();

    internal DbSet<SignedOutRecord> SignedOut => Set<SignedOutRecord>();

    internal DbSet<RegisteredClientRecord> RegisteredClients => Set<RegisteredClientRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<ProviderRecord>(e => {
            e.ToTable("providers");
            e.HasKey(x => x.Name);
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(32);
            e.Property(x => x.DisplayName).HasColumnName("display_name").HasMaxLength(100);
            e.Property(x => x.Preset).HasColumnName("preset").HasMaxLength(16);
            e.Property(x => x.Tenant).HasColumnName("tenant").HasMaxLength(2048);
            e.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(512);
            e.Property(x => x.ClientSecret).HasColumnName("client_secret");
            e.Property(x => x.AllowedEmailDomains).HasColumnName("allowed_email_domains");
            e.Property(x => x.RequiredClaims).HasColumnName("required_claims").HasColumnType("jsonb");
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(256);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<AccessTokenRecord>(e => {
            e.ToTable("access_tokens");
            e.HasKey(x => x.Hash);
            e.Property(x => x.Hash).HasColumnName("hash").HasMaxLength(64);
            e.Property(x => x.FamilyId).HasColumnName("family_id").HasMaxLength(64);
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.Grant).HasColumnName("grant");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => x.FamilyId);
            e.HasIndex(x => x.Subject);
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<RefreshTokenRecord>(e => {
            e.ToTable("refresh_tokens");
            e.HasKey(x => x.Hash);
            e.Property(x => x.Hash).HasColumnName("hash").HasMaxLength(64);
            e.Property(x => x.FamilyId).HasColumnName("family_id").HasMaxLength(64);
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.Grant).HasColumnName("grant");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.SpentUntil).HasColumnName("spent_until");
            e.HasIndex(x => x.FamilyId);
            e.HasIndex(x => x.Subject);
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<RevokedFamilyRecord>(e => {
            e.ToTable("revoked_families");
            e.HasKey(x => x.FamilyId);
            e.Property(x => x.FamilyId).HasColumnName("family_id").HasMaxLength(64);
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<AuthorizationCodeRecord>(e => {
            e.ToTable("authorization_codes");
            e.HasKey(x => x.Hash);
            e.Property(x => x.Hash).HasColumnName("hash").HasMaxLength(64);
            e.Property(x => x.Grant).HasColumnName("grant");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<ConsentRecord>(e => {
            e.ToTable("consents");
            e.HasKey(x => x.Key);
            e.Property(x => x.Key).HasColumnName("key").HasMaxLength(64);
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<SignedOutRecord>(e => {
            e.ToTable("signed_out");
            e.HasKey(x => x.Subject);
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.At).HasColumnName("at");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => x.ExpiresAt);
        });
        modelBuilder.Entity<RegisteredClientRecord>(e => {
            e.ToTable("registered_clients");
            e.HasKey(x => x.ClientId);
            e.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(128);
            e.Property(x => x.Client).HasColumnName("client");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.HasIndex(x => x.ExpiresAt);
        });
    }
}

internal sealed class AuthDesignTimeFactory : IDesignTimeDbContextFactory<AuthDbContext> {
    public AuthDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<AuthDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<AuthDbContext>(), "Host=localhost;Database=neti", AuthDbContext.Schema).Options);
}
