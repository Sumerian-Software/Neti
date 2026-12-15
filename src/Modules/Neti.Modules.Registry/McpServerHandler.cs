using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Registry.Contracts;
using Npgsql;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>Registry commands. Every change is audited and broadcast so every node reloads its backends.</summary>
public static class McpServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        CreateMcpServer command, RegistryStore store, IAuditWriter audit, IMessageContext messaging,
        TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsValid(command.Name)) {
            return RegistryResult.Fail("Name must be 1-32 lowercase letters, digits or dashes, and may not contain '__'.");
        }
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return RegistryResult.Fail("URL must be an absolute http or https URL.");
        }

        var now = time.GetUtcNow();
        var record = new McpServerRecord {
            Id = Guid.CreateVersion7(),
            Name = command.Name,
            DisplayName = Clean(command.DisplayName),
            Url = command.Url.ToString(),
            Enabled = true,
            CreatedAt = now,
            UpdatedAt = now,
            UpdatedBy = command.Actor.Name ?? command.Actor.Subject,
        };
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            db.McpServers.Add(record);
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateException ex) when (ex.InnerException is PostgresException { SqlState: PostgresErrorCodes.UniqueViolation }) {
                return RegistryResult.Fail($"A server named '{command.Name}' already exists.");
            }
        }

        await Changed(audit, messaging, "registry.server.created", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return RegistryResult.Ok(McpServerDirectory.ToInfo(record));
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        UpdateMcpServer command, RegistryStore store, IAuditWriter audit, IMessageContext messaging,
        TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return RegistryResult.Fail("URL must be an absolute http or https URL.");
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        McpServerRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.McpServers.FirstOrDefaultAsync(s => s.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return RegistryResult.Fail("That server no longer exists.");
            }
            db.Entry(record).Property(x => x.Version).OriginalValue = command.Version;
            record.DisplayName = Clean(command.DisplayName);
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

        await Changed(audit, messaging, "registry.server.updated", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return RegistryResult.Ok(McpServerDirectory.ToInfo(record));
    }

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

        await Changed(audit, messaging, "registry.server.deleted", command.Actor, record, cancellationToken).ConfigureAwait(false);
        return RegistryResult.Ok();
    }

    private static async Task Changed(
        IAuditWriter audit, IMessageContext messaging, string action, Actor actor, McpServerRecord record, CancellationToken ct) {
        await audit.WriteAsync(new AuditEvent {
            Action = action,
            Outcome = AuditOutcome.Success,
            Actor = actor.Subject,
            ActorName = actor.Name,
            Target = record.Name,
            Reason = $"url={record.Url} enabled={record.Enabled}",
        }, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new McpServersChanged()).ConfigureAwait(false);
    }

    private static string? Clean(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim()[..Math.Min(value.Trim().Length, 100)];
}
