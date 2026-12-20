using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;
using Npgsql;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>Registers a server. Audited and broadcast so every node loads it.</summary>
public static class CreateServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        CreateMcpServer command, RegistryDbContext db, AuditScope audit, IMessageContext messaging,
        ISecretProtector protector, TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsValid(command.Name)) {
            return audit.Refuse("Name must be 1-32 lowercase letters, digits or dashes, and may not contain '__'.");
        }
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return audit.Refuse("URL must be an absolute http or https URL.");
        }
        if (ServerRules.Invalid(command.Auth, protector) is { } authError) {
            return audit.Refuse(authError);
        }

        var now = time.GetUtcNow();
        var record = new McpServerRecord {
            Id = Guid.CreateVersion7(),
            Name = command.Name,
            DisplayName = ServerRules.Clean(command.DisplayName),
            Url = command.Url.ToString(),
            Enabled = true,
            CreatedAt = now,
            UpdatedAt = now,
            UpdatedBy = command.Actor.Name ?? command.Actor.Subject,
        };
        if (ServerRules.ApplyAuth(record, command.Auth, protector, urlChanged: false) is { } applyError) {
            return audit.Refuse(applyError);
        }
        if (await db.McpServers.AnyAsync(s => s.Name == command.Name, cancellationToken).ConfigureAwait(false)) {
            return audit.Refuse($"A server named '{command.Name}' already exists.");
        }
        db.McpServers.Add(record);
        try {
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        } catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation }) {
            return audit.Refuse($"A server named '{command.Name}' already exists.");
        }
        audit.Changed(record.Name, ServerRules.Describe(record));
        await messaging.PublishAsync(new McpServersChanged()).ConfigureAwait(false);
        return RegistryResult.Ok(McpServerDirectory.ToInfo(record));
    }
}
