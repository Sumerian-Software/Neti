using Neti.Modules.Access.Contracts;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Neti.Persistence;

namespace Neti.Modules.Access;

internal sealed class PersonRecord {
    public string Subject { get; set; } = "";

    public string? Name { get; set; }

    public string Provider { get; set; } = "";

    /// <summary>JSON array of {Type, Value}.</summary>
    public string Claims { get; set; } = "[]";

    public DateTimeOffset FirstSeenAt { get; set; }

    /// <summary>Null for someone imported who hasn't signed in yet.</summary>
    public DateTimeOffset? LastSignInAt { get; set; }
}

internal sealed class PeopleImportRecord {
    public string Provider { get; set; } = "";

    /// <summary>JSON array of {Id, Name}.</summary>
    public string Groups { get; set; } = "[]";

    public DateTimeOffset SyncedAt { get; set; }

    public string SyncedBy { get; set; } = "";
}

internal sealed class GroupRecord {
    public Guid Id { get; set; }

    public string Name { get; set; } = "";

    public string? Description { get; set; }

    public List<string> Subjects { get; set; } = [];

    /// <summary>JSON array of {Claim, Value}.</summary>
    public string Claims { get; set; } = "[]";

    public DateTimeOffset CreatedAt { get; set; }

    public string CreatedBy { get; set; } = "";

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";

    public uint Version { get; set; }
}

internal sealed class RoleRecord {
    public Guid Id { get; set; }

    public string Name { get; set; } = "";

    public string? Description { get; set; }

    public List<string> Permissions { get; set; } = [];

    public List<string> Subjects { get; set; } = [];

    /// <summary>JSON array of {Claim, Value}.</summary>
    public string Claims { get; set; } = "[]";

    public DateTimeOffset CreatedAt { get; set; }

    public string CreatedBy { get; set; } = "";

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";

    public uint Version { get; set; }
}

internal sealed class OwnerRecord {
    public string Subject { get; set; } = "";

    public string? Name { get; set; }

    public DateTimeOffset ClaimedAt { get; set; }
}

internal sealed class SetupRecord {
    public int Id { get; set; } = 1;

    /// <summary>SHA-256 of the normalised setup code; the code itself is only ever printed to the log.</summary>
    public string? CodeHash { get; set; }

    public DateTimeOffset? IssuedAt { get; set; }

    public DateTimeOffset? ExpiresAt { get; set; }

    public string? IssuedBy { get; set; }

    public int FailedAttempts { get; set; }

    public DateTimeOffset? LastFailedAt { get; set; }

    public List<string> Acknowledged { get; set; } = [];

    public DateTimeOffset? DismissedAt { get; set; }

    /// <summary>When owners last changed; written so changes to owners conflict with each other and with claiming.</summary>
    public DateTimeOffset? OwnersChangedAt { get; set; }

    public uint Version { get; set; }
}

internal sealed class ServerAccessRecord {
    public Guid ServerId { get; set; }

    public List<Guid> GroupIds { get; set; } = [];

    public ServerAudience Audience { get; set; } = ServerAudience.Nobody;

    public string ToolMode { get; set; } = ToolModes.AllowAll;

    public DateTimeOffset UpdatedAt { get; set; }

    public string UpdatedBy { get; set; } = "";
}

internal sealed class ToolRecord {
    public Guid ServerId { get; set; }

    public string Name { get; set; } = "";

    public string? Description { get; set; }

    public string? ServerTitle { get; set; }

    public bool? ServerReadOnlyHint { get; set; }

    public bool? ServerDestructiveHint { get; set; }

    /// <summary>An administrator's choice; null follows the server's mode.</summary>
    public bool? Enabled { get; set; }

    public string? TitleOverride { get; set; }

    public string? DescriptionOverride { get; set; }

    public bool? ReadOnlyHint { get; set; }

    public bool? DestructiveHint { get; set; }

    public string? OperationArgument { get; set; }

    public DateTimeOffset? RetiredAt { get; set; }

    public string? RetiredHint { get; set; }

    public DateTimeOffset FirstSeenAt { get; set; }
}

internal static class ToolModes {
    public const string AllowAll = "allow_all";
    public const string Allowlist = "allowlist";
}

/// <summary>The Access module's database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AccessDbContext(DbContextOptions<AccessDbContext> options) : ModuleDbContext(options) {
    public const string Schema = "access";

    internal DbSet<PersonRecord> People => Set<PersonRecord>();

    internal DbSet<PeopleImportRecord> PeopleImports => Set<PeopleImportRecord>();

    internal DbSet<GroupRecord> Groups => Set<GroupRecord>();

    internal DbSet<ServerAccessRecord> Servers => Set<ServerAccessRecord>();

    internal DbSet<RoleRecord> Roles => Set<RoleRecord>();

    internal DbSet<OwnerRecord> Owners => Set<OwnerRecord>();

    internal DbSet<SetupRecord> Setup => Set<SetupRecord>();

    internal DbSet<ToolRecord> Tools => Set<ToolRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) {
        base.OnModelCreating(modelBuilder);
        modelBuilder.HasDefaultSchema(Schema);
        modelBuilder.Entity<PersonRecord>(e => {
            e.ToTable("people");
            e.HasKey(x => x.Subject);
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(256);
            e.Property(x => x.Provider).HasColumnName("provider").HasMaxLength(64);
            e.Property(x => x.Claims).HasColumnName("claims").HasColumnType("jsonb");
            e.Property(x => x.FirstSeenAt).HasColumnName("first_seen_at");
            // Stops an import from overwriting the claims of someone who signs in while it runs.
            e.Property(x => x.LastSignInAt).HasColumnName("last_sign_in_at").IsConcurrencyToken();
        });
        modelBuilder.Entity<PeopleImportRecord>(e => {
            e.ToTable("people_imports");
            e.HasKey(x => x.Provider);
            e.Property(x => x.Provider).HasColumnName("provider").HasMaxLength(64);
            e.Property(x => x.Groups).HasColumnName("groups").HasColumnType("jsonb");
            e.Property(x => x.SyncedAt).HasColumnName("synced_at");
            e.Property(x => x.SyncedBy).HasColumnName("synced_by").HasMaxLength(256);
        });
        modelBuilder.Entity<GroupRecord>(e => {
            e.ToTable("groups");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(60);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.Description).HasColumnName("description").HasMaxLength(300);
            e.Property(x => x.Subjects).HasColumnName("subjects");
            e.Property(x => x.Claims).HasColumnName("claims").HasColumnType("jsonb");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(256);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<SetupRecord>(e => {
            e.ToTable("setup");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id").ValueGeneratedNever();
            e.Property(x => x.CodeHash).HasColumnName("code_hash").HasMaxLength(64);
            e.Property(x => x.IssuedAt).HasColumnName("issued_at");
            e.Property(x => x.ExpiresAt).HasColumnName("expires_at");
            e.Property(x => x.IssuedBy).HasColumnName("issued_by").HasMaxLength(256);
            e.Property(x => x.FailedAttempts).HasColumnName("failed_attempts");
            e.Property(x => x.LastFailedAt).HasColumnName("last_failed_at");
            e.PrimitiveCollection(x => x.Acknowledged).HasColumnName("acknowledged");
            e.Property(x => x.DismissedAt).HasColumnName("dismissed_at");
            e.Property(x => x.OwnersChangedAt).HasColumnName("owners_changed_at");
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<OwnerRecord>(e => {
            e.ToTable("owners");
            e.HasKey(x => x.Subject);
            e.Property(x => x.Subject).HasColumnName("subject").HasMaxLength(300);
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(256);
            e.Property(x => x.ClaimedAt).HasColumnName("claimed_at");
        });
        modelBuilder.Entity<RoleRecord>(e => {
            e.ToTable("roles");
            e.HasKey(x => x.Id);
            e.Property(x => x.Id).HasColumnName("id");
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(60);
            e.HasIndex(x => x.Name).IsUnique();
            e.Property(x => x.Description).HasColumnName("description").HasMaxLength(300);
            e.Property(x => x.Permissions).HasColumnName("permissions");
            e.Property(x => x.Subjects).HasColumnName("subjects");
            e.Property(x => x.Claims).HasColumnName("claims").HasColumnType("jsonb");
            e.Property(x => x.CreatedAt).HasColumnName("created_at");
            e.Property(x => x.CreatedBy).HasColumnName("created_by").HasMaxLength(256);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
            e.Property(x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<ServerAccessRecord>(e => {
            e.ToTable("servers");
            e.HasKey(x => x.ServerId);
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.GroupIds).HasColumnName("group_ids");
            e.Property(x => x.Audience).HasColumnName("audience").HasConversion<string>().HasMaxLength(16);
            e.Property(x => x.ToolMode).HasColumnName("tool_mode").HasMaxLength(16);
            e.Property(x => x.UpdatedAt).HasColumnName("updated_at");
            e.Property(x => x.UpdatedBy).HasColumnName("updated_by").HasMaxLength(256);
        });
        modelBuilder.Entity<ToolRecord>(e => {
            e.ToTable("tools");
            e.HasKey(x => new { x.ServerId, x.Name });
            e.Property(x => x.ServerId).HasColumnName("server_id");
            e.Property(x => x.Name).HasColumnName("name").HasMaxLength(128);
            e.Property(x => x.Description).HasColumnName("description").HasMaxLength(4000);
            e.Property(x => x.ServerTitle).HasColumnName("server_title").HasMaxLength(200);
            e.Property(x => x.ServerReadOnlyHint).HasColumnName("server_read_only_hint");
            e.Property(x => x.ServerDestructiveHint).HasColumnName("server_destructive_hint");
            e.Property(x => x.Enabled).HasColumnName("enabled");
            e.Property(x => x.FirstSeenAt).HasColumnName("first_seen_at");
            e.Property(x => x.TitleOverride).HasColumnName("title_override").HasMaxLength(100);
            e.Property(x => x.DescriptionOverride).HasColumnName("description_override").HasMaxLength(4000);
            e.Property(x => x.ReadOnlyHint).HasColumnName("read_only_hint");
            e.Property(x => x.DestructiveHint).HasColumnName("destructive_hint");
            e.Property(x => x.OperationArgument).HasColumnName("operation_argument").HasMaxLength(200);
            e.Property(x => x.RetiredAt).HasColumnName("retired_at");
            e.Property(x => x.RetiredHint).HasColumnName("retired_hint").HasMaxLength(500);
        });
    }
}

internal sealed class AccessDesignTimeFactory : IDesignTimeDbContextFactory<AccessDbContext> {
    public AccessDbContext CreateDbContext(string[] args) => new(
        (DbContextOptions<AccessDbContext>)ModuleDatabases.Configure(
            new DbContextOptionsBuilder<AccessDbContext>(), "Host=localhost;Database=neti", AccessDbContext.Schema).Options);
}

/// <summary>Opens the access database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class AccessStore {
    private readonly IDbContextFactory<AccessDbContext> _databases;

    internal AccessStore(IDbContextFactory<AccessDbContext> databases, TimeProvider time) {
        _databases = databases;
        Time = time;
    }

    internal TimeProvider Time { get; }

    internal Task<AccessDbContext> OpenAsync(CancellationToken cancellationToken) => _databases.CreateDbContextAsync(cancellationToken);
}
