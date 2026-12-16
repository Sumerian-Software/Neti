using Microsoft.EntityFrameworkCore;

namespace Neti.Modules.PromptSecurity;

/// <summary>Opens the prompt security database. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class PromptSecurityStore {
    private readonly IDbContextFactory<PromptSecurityDbContext> _databases;

    internal PromptSecurityStore(IDbContextFactory<PromptSecurityDbContext> databases) => _databases = databases;

    internal Task<PromptSecurityDbContext> OpenAsync(CancellationToken cancellationToken) =>
        _databases.CreateDbContextAsync(cancellationToken);
}
