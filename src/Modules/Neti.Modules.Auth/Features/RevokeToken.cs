using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Caching.Hybrid;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>
/// RFC 7009 revocation. Answers 200 whether or not the token existed, and only revokes tokens
/// issued to the calling client. A refresh token revokes its whole family.
/// </summary>
internal static class RevokeToken {
    public static void Map(IEndpointRouteBuilder endpoints) => AuthModule.FormPost(endpoints.MapPost(Path, HandleAsync));

    public const string Path = "/revoke";

    public static async Task<IResult> HandleAsync(
        HttpContext http,
        ClientAuthenticator authenticator,
        ITokenStore store,
        IMessageBus bus,
        IAuditWriter audit) {
        if (!http.Request.HasFormContentType) {
            return OAuthResponses.Error(http, "invalid_request", "expected application/x-www-form-urlencoded");
        }
        var ct = http.RequestAborted;
        var form = await http.Request.ReadFormAsync(ct).ConfigureAwait(false);

        var auth = await authenticator.AuthenticateAsync(http.Request, form, http.RequestAborted).ConfigureAwait(false);
        if (auth.Client is not { } client) {
            await audit.WriteAsync(new AuditEvent {
                Action = "auth.revoke.denied",
                Outcome = AuditOutcome.Denied,
                Reason = auth.Error!.Error,
            }, ct).ConfigureAwait(false);
            return OAuthResponses.Error(http, auth.Error!, auth.UsedBasic);
        }

        string? token = form["token"];
        if (string.IsNullOrEmpty(token)) {
            return OAuthResponses.Error(http, "invalid_request", "token is required");
        }

        var hash = TokenHash.Compute(token);
        var refreshFirst = string.Equals(form["token_type_hint"], "refresh_token", StringComparison.Ordinal);
        var revoked = refreshFirst
            ? await TryRevokeRefreshAsync(hash, client, store, bus, ct).ConfigureAwait(false)
              || await TryRevokeAccessAsync(hash, client, store, bus, ct).ConfigureAwait(false)
            : await TryRevokeAccessAsync(hash, client, store, bus, ct).ConfigureAwait(false)
              || await TryRevokeRefreshAsync(hash, client, store, bus, ct).ConfigureAwait(false);

        if (!revoked) {
            await audit.WriteAsync(new AuditEvent {
                Action = "auth.revoke.ignored",
                Outcome = AuditOutcome.Success,
                ClientId = client.ClientId,
                Reason = "unknown_or_foreign_token",
            }, ct).ConfigureAwait(false);
        }
        OAuthResponses.NoStore(http);
        return Results.Ok();
    }

    private static async ValueTask<bool> TryRevokeAccessAsync(
        string hash, OAuthClient client, ITokenStore store, IMessageBus bus, CancellationToken ct) {
        var grant = await store.FindAccessAsync(hash, ct).ConfigureAwait(false);
        if (grant is null || !string.Equals(grant.ClientId, client.ClientId, StringComparison.Ordinal)) {
            return false;
        }
        await bus.InvokeAsync(new RevokeAccessToken(hash, grant.Subject, client.ClientId), ct).ConfigureAwait(false);
        return true;
    }

    private static async ValueTask<bool> TryRevokeRefreshAsync(
        string hash, OAuthClient client, ITokenStore store, IMessageBus bus, CancellationToken ct) {
        var grant = await store.FindRefreshAsync(hash, ct).ConfigureAwait(false);
        if (grant is null || !string.Equals(grant.ClientId, client.ClientId, StringComparison.Ordinal)) {
            return false;
        }
        await bus.InvokeAsync(new RevokeTokenFamily(grant.FamilyId, grant.Subject, client.ClientId, "revoked_by_client"), ct)
            .ConfigureAwait(false);
        return true;
    }
}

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
