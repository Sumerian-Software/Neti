using Microsoft.EntityFrameworkCore;

namespace Neti.Modules.Registry;

/// <summary>Opens the registry database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class RegistryStore {
    private readonly IDbContextFactory<RegistryDbContext> _databases;

    internal RegistryStore(IDbContextFactory<RegistryDbContext> databases) => _databases = databases;

    internal Task<RegistryDbContext> OpenAsync(CancellationToken cancellationToken) =>
        _databases.CreateDbContextAsync(cancellationToken);
}
