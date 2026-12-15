using Microsoft.AspNetCore.Http;
using Neti.Abstractions.Audit;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>
/// RFC 7009 revocation. Answers 200 whether or not the token existed, and only revokes tokens
/// issued to the calling client. A refresh token revokes its whole family.
/// </summary>
internal static class RevocationEndpoint {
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
