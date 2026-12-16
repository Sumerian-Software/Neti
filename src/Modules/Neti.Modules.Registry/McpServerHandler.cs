using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;
using Npgsql;
using Wolverine;

namespace Neti.Modules.Registry;

/// <summary>Registry commands. Every change is audited and broadcast so every node reloads its backends.</summary>
public static class McpServerHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<RegistryResult> Handle(
        CreateMcpServer command, RegistryStore store, IAuditWriter audit, IMessageContext messaging,
        ISecretProtector protector, TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsValid(command.Name)) {
            return RegistryResult.Fail("Name must be 1-32 lowercase letters, digits or dashes, and may not contain '__'.");
        }
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return RegistryResult.Fail("URL must be an absolute http or https URL.");
        }
        if (Invalid(command.Auth, protector) is { } authError) {
            return RegistryResult.Fail(authError);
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
        ApplyAuth(record, command.Auth, protector);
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
        ISecretProtector protector, TimeProvider time, CancellationToken cancellationToken) {
        if (!McpServerNames.IsAllowedUrl(command.Url)) {
            return RegistryResult.Fail("URL must be an absolute http or https URL.");
        }
        if (Invalid(command.Auth, protector) is { } authError) {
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
            record.DisplayName = Clean(command.DisplayName);
            record.Url = command.Url.ToString();
            record.Enabled = command.Enabled;
            ApplyAuth(record, command.Auth, protector);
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
            Reason = $"url={record.Url} enabled={record.Enabled} auth={record.AuthMode}",
        }, ct).ConfigureAwait(false);
        await messaging.PublishAsync(new McpServersChanged()).ConfigureAwait(false);
    }

    internal static string SecretContext(Guid serverId) => $"registry.oauth_client_secret:{serverId:N}";

    private static string? Invalid(McpServerAuthSettings auth, ISecretProtector protector) {
        if (auth.Mode != McpAuthMode.OAuth) {
            return null;
        }
        if (auth.ClientId?.Trim() is { Length: > 2048 } || auth.Scopes?.Trim() is { Length: > 1024 } || auth.Issuer?.Trim() is { Length: > 2048 }) {
            return "Authorization server, client id or scopes are too long.";
        }
        if (Blank(auth.Issuer) is { } issuer && !McpServerNames.IsAllowedIssuer(issuer)) {
            return "The authorization server must be an https URL (http only on loopback), without a query.";
        }
        if (Blank(auth.ClientId) is not null && Blank(auth.Issuer) is null) {
            return "A client id needs the authorization server it was issued by, so its secret and users' sign-ins go nowhere else.";
        }
        if (!string.IsNullOrEmpty(auth.ClientSecret)) {
            if (string.IsNullOrWhiteSpace(auth.ClientId)) {
                return "A client secret needs a client id.";
            }
            if (!protector.IsAvailable) {
                return "Storing a client secret needs Neti:Secrets:Keys to be configured.";
            }
        }
        return null;
    }

    private static void ApplyAuth(McpServerRecord record, McpServerAuthSettings auth, ISecretProtector protector) {
        record.AuthMode = AuthModes.From(auth.Mode);
        if (auth.Mode != McpAuthMode.OAuth) {
            record.OAuthIssuer = null;
            record.OAuthClientId = null;
            record.OAuthClientSecret = null;
            record.OAuthScopes = null;
            return;
        }
        var clientChanged = record.OAuthClientId != Blank(auth.ClientId) || record.OAuthIssuer != Blank(auth.Issuer);
        record.OAuthIssuer = Blank(auth.Issuer);
        record.OAuthClientId = Blank(auth.ClientId);
        record.OAuthScopes = Blank(auth.Scopes);
        if (!string.IsNullOrEmpty(auth.ClientSecret) && record.OAuthClientId is not null) {
            record.OAuthClientSecret = protector.Protect(auth.ClientSecret, SecretContext(record.Id));
        } else if (record.OAuthClientId is null || auth.ClientSecret is { Length: 0 } || clientChanged) {
            record.OAuthClientSecret = null;
        }
    }

    private static string? Blank(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static string? Clean(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim()[..Math.Min(value.Trim().Length, 100)];
}
