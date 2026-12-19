using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Persistence;

namespace Neti.Modules.Connections;

/// <summary>A client Neti registered dynamically at a server's authorization server.</summary>
internal sealed class RegistrationRecord {
    public Guid ServerId { get; set; }

    public string Issuer { get; set; } = "";

    public string ClientId { get; set; } = "";

    /// <summary>Encrypted.</summary>
    public string? ClientSecret { get; set; }

    public string AuthMethod { get; set; } = "";

    public string RedirectUri { get; set; } = "";

    public DateTimeOffset RegisteredAt { get; set; }
}

/// <summary>One user's grant at one server. Tokens are encrypted and bound to the user and server.</summary>
internal sealed class UserTokenRecord {
    public string Subject { get; set; } = "";

    public Guid ServerId { get; set; }

    /// <summary>The server URL the grant was made for; a changed URL invalidates it.</summary>
    public string ServerUrl { get; set; } = "";

    public string Issuer { get; set; } = "";

    public string Resource { get; set; } = "";

    public string TokenEndpoint { get; set; } = "";

    public string? RevocationEndpoint { get; set; }

    public string ClientKind { get; set; } = "";

    public string ClientId { get; set; } = "";

    public string AuthMethod { get; set; } = "";

    public string AccessToken { get; set; } = "";

    public string? RefreshToken { get; set; }

    public DateTimeOffset? ExpiresAt { get; set; }

    public string? Scope { get; set; }

    public string State { get; set; } = TokenStates.Connected;

    public string? UserName { get; set; }

    public DateTimeOffset ConnectedAt { get; set; }

    public DateTimeOffset? RefreshedAt { get; set; }

    /// <summary>Set while one node refreshes the grant, so no two nodes spend the same refresh token.</summary>
    public DateTimeOffset? RefreshingUntil { get; set; }

    public string? LastError { get; set; }
}

internal static class TokenStates {
    public const string Connected = "connected";
    public const string Reconnect = "reconnect";
}

internal sealed class ConnectionsDbContext(DbContextOptions<ConnectionsDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "connections";

    public DbSet<RegistrationRecord> Registrations => Set<RegistrationRecord>();

    public DbSet<UserTokenRecord> UserTokens => Set<UserTokenRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<RegistrationRecord>(e => {
            e.ToTable("registrations");
            e.HasKey(x => new { x.ServerId, x.Issuer });
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.Issuer).HasColumnName("issuer").HasMaxLength(2048);
            e.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(2048);
            e.Property(x => x.ClientSecret).HasColumnName("client_secret");
            e.Property(x => x.AuthMethod).HasColumnName("auth_method").HasMaxLength(64);
            e.Property(x => x.RedirectUri).HasColumnName("redirect_uri").HasMaxLength(2048);
            e.Property(x => x.RegisteredAt).HasColumnName("registered_at");
        });
        modelBuilder.Entity<UserTokenRecord>(e => {
            e.ToTable("user_tokens");
            e.HasKey(x => new { x.Subject, x.ServerId });
            e.HasIndex(x => x.ServerId);
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.ServerUrl).HasColumnName("server_url").HasMaxLength(2048);
            e.Property(x => x.Issuer).HasColumnName("issuer").HasMaxLength(2048);
            e.Property(x => x.Resource).HasColumnName("resource").HasMaxLength(2048);
            e.Property(x => x.TokenEndpoint).HasColumnName("token_endpoint").HasMaxLength(2048);
            e.Property(x => x.RevocationEndpoint).HasColumnName("revocation_endpoint").HasMaxLength(2048);
            e.Property(x => x.ClientKind).HasColumnName("client_kind").HasMaxLength(16);
            e.Property(x => x.ClientId).HasColumnName("client_id").HasMaxLength(2048);
            e.Property(x => x.AuthMethod).HasColumnName("auth_method").HasMaxLength(64);
            e.Property(x => x.AccessToken).HasColumnName("access_token");
            e.Property(x => x.RefreshToken).HasColumnName("refresh_token");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.Scope).HasColumnName("scope").HasMaxLength(2048);
            e.Property(x => x.State).HasColumnName("state").HasMaxLength(16);
            e.Property(x => x.UserName).HasColumnName("user_name").HasMaxLength(256);
            e.Property(x => x.ConnectedAt).HasColumnName("connected_at");
            e.Property(x => x.RefreshedAt).HasColumnName("refreshed_at");
            e.Property(x => x.RefreshingUntil).HasColumnName("refreshing_until");
            e.Property(x => x.LastError).HasColumnName("last_error").HasMaxLength(512);
        });
    }
}

internal sealed class ConnectionsDesignTimeFactory : IDesignTimeDbContextFactory<ConnectionsDbContext> {
    public ConnectionsDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<ConnectionsDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<ConnectionsDbContext>(), "Host=localhost;Database=neti", ConnectionsDbContext.Schema).Options);
}

/// <summary>Opens the connections database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class ConnectionsStore {
    private readonly IDbContextFactory<ConnectionsDbContext> _databases;

    internal ConnectionsStore(IDbContextFactory<ConnectionsDbContext> databases) => _databases = databases;

    internal Task<ConnectionsDbContext> OpenAsync(CancellationToken cancellationToken) =>
        _databases.CreateDbContextAsync(cancellationToken);
}
