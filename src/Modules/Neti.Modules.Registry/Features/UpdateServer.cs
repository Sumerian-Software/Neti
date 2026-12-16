using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>Changes a server, refusing a stale version. Audited and broadcast so every node reloads it.</summary>
public static class UpdateServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        UpdateMcpServer command, RegistryStore store, IAuditWriter audit, IMessageContext messaging,
        ISecretProtector protector, TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return RegistryResult.Fail("URL must be an absolute http or https URL.");
        }
        if (ServerRules.Invalid(command.Auth, protector) is { } authError) {
            return RegistryResult.Fail(authError);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        McpServerRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.McpServers.FirstOrDefaultAsync(s => s.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return RegistryResult.Fail("That server no longer exists.");
            }
            db.Entry(record).Property(x => x.Version).OriginalValue = command.Version;
            var originChanged = !string.Equals(new Uri(record.Url).GetLeftPart(UriPartial.Authority),
                command.Url.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
            if (ServerRules.ApplyAuth(record, command.Auth, protector, originChanged) is { } applyError) {
                return RegistryResult.Fail(applyError);
            }
            record.DisplayName = ServerRules.Clean(command.DisplayName);
            record.Url = command.Url.ToString();
            record.Enabled = command.Enabled;
            record.UpdatedAt = time.GetUtcNow();
            record.UpdatedBy = command.Actor.Name ?? command.Actor.Subject;
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return RegistryResult.Fail("Someone else changed this server. Reload and try again.");
            }
        }

        await ServerRules.ChangedAsync(audit, messaging, "registry.server.updated", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return RegistryResult.Ok(McpServerDirectory.ToInfo(record));
    }
}
