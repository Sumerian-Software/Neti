using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>Removes a server. Audited and broadcast so every node drops it.</summary>
public static class DeleteServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        DeleteMcpServer command, RegistryStore store, IAuditWriter audit, IMessageContext messaging,
        CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        McpServerRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.McpServers.FirstOrDefaultAsync(s => s.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return RegistryResult.Ok();
            }
            db.McpServers.Remove(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }

        await ServerRules.ChangedAsync(audit, messaging, "registry.server.deleted", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return RegistryResult.Ok();
    }
}
