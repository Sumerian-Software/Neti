using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>Removes a server. Audited and broadcast so every node drops it.</summary>
public static class DeleteServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        DeleteMcpServer command, RegistryDbContext db, AuditScope audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        var record = await db.McpServers.FirstOrDefaultAsync(s => s.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Unchanged();
            return RegistryResult.Ok();
        }
        db.McpServers.Remove(record);
        audit.Changed(record.Name, ServerRules.Describe(record));
        await messaging.PublishAsync(new McpServersChanged()).ConfigureAwait(false);
        return RegistryResult.Ok();
    }
}
