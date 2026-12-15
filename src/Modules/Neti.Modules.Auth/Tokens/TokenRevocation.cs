using Microsoft.Extensions.Caching.Hybrid;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>Revoke one access token, identified by its hash.</summary>
public sealed record RevokeAccessToken(string TokenHash, string? RevokedBy, string? ClientId);

/// <summary>Revoke every access and refresh token descended from one authorization.</summary>
public sealed record RevokeTokenFamily(string FamilyId, string? RevokedBy, string? ClientId, string Reason);

/// <summary>An access token was revoked; every node drops its cached validation.</summary>
public sealed record AccessTokenRevoked(string TokenHash) : IBroadcastMessage;

/// <summary>Removes one access grant, then tells every node to forget it.</summary>
public static class RevokeAccessTokenHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        RevokeAccessToken command,
        ITokenStore store,
        HybridCache cache,
        IAuditWriter audit,
        IMessageContext messaging,
        CancellationToken cancellationToken) {
        await store.RemoveAccessAsync(command.TokenHash, cancellationToken).ConfigureAwait(false);
        await cache.RemoveAsync(AccessTokenValidator.CacheKey(command.TokenHash), cancellationToken).ConfigureAwait(false);
        await audit.WriteAsync(new AuditEvent {
            Action = "auth.token.revoked",
            Outcome = AuditOutcome.Success,
            Actor = command.RevokedBy,
            ClientId = command.ClientId,
        }, cancellationToken).ConfigureAwait(false);
        await messaging.PublishAsync(new AccessTokenRevoked(command.TokenHash)).ConfigureAwait(false);
    }
}

/// <summary>Removes a whole token family, then tells every node to forget its access tokens.</summary>
public static class RevokeTokenFamilyHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(
        RevokeTokenFamily command,
        ITokenStore store,
        HybridCache cache,
        IAuditWriter audit,
        IMessageContext messaging,
        CancellationToken cancellationToken) {
        var accessHashes = await store.RemoveFamilyAsync(command.FamilyId, cancellationToken).ConfigureAwait(false);
        foreach (var hash in accessHashes) {
            await cache.RemoveAsync(AccessTokenValidator.CacheKey(hash), cancellationToken).ConfigureAwait(false);
            await messaging.PublishAsync(new AccessTokenRevoked(hash)).ConfigureAwait(false);
        }
        await audit.WriteAsync(new AuditEvent {
            Action = "auth.family.revoked",
            Outcome = AuditOutcome.Success,
            Actor = command.RevokedBy,
            ClientId = command.ClientId,
            Reason = command.Reason,
        }, cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>Drops this node's cached validation of a revoked token.</summary>
public static class AccessTokenRevokedHandler {
    /// <summary>Wolverine handler.</summary>
    public static ValueTask Handle(AccessTokenRevoked message, HybridCache cache, CancellationToken cancellationToken) =>
        cache.RemoveAsync(AccessTokenValidator.CacheKey(message.TokenHash), cancellationToken);
}
