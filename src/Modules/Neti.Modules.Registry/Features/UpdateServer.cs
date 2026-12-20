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
        UpdateMcpServer command, RegistryDbContext db, AuditScope audit, IMessageContext messaging,
        ISecretProtector protector, TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return audit.Refuse("URL must be an absolute http or https URL.");
        }
        if (ServerRules.Invalid(command.Auth, protector) is { } authError) {
            return audit.Refuse(authError);
        }
        var record = await db.McpServers.FirstOrDefaultAsync(s => s.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return audit.Refuse("That server no longer exists.");
        }
        db.Entry(record).Property(x => x.Version).OriginalValue = command.Version;
        var originChanged = !string.Equals(new Uri(record.Url).GetLeftPart(UriPartial.Authority),
            command.Url.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase);
        if (ServerRules.ApplyAuth(record, command.Auth, protector, originChanged) is { } applyError) {
            return audit.Refuse(applyError);
        }
        record.DisplayName = ServerRules.Clean(command.DisplayName);
        record.Url = command.Url.ToString();
        record.Enabled = command.Enabled;
        record.UpdatedAt = time.GetUtcNow();
        record.UpdatedBy = command.Actor.Name ?? command.Actor.Subject;
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateConcurrencyException) {
            return audit.Refuse("Someone else changed this server. Reload and try again.");
        }
        audit.Changed(record.Name, ServerRules.Describe(record));
        await messaging.PublishAsync(new McpServersChanged()).ConfigureAwait(false);
        return RegistryResult.Ok(McpServerDirectory.ToInfo(record));
    }
}
