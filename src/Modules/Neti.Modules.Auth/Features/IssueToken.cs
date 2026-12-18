using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>OAuth 2.1 token endpoint: authorization_code with PKCE, rotating refresh_token, client_credentials.</summary>
internal static class IssueToken {
    public static void Map(IEndpointRouteBuilder endpoints) => AuthModule.FormPost(endpoints.MapPost(Path, HandleAsync));

    public const string Path = "/token";

    public static async Task<IResult> HandleAsync(
        HttpContext http,
        ClientAuthenticator authenticator,
        TokenIssuer issuer,
        ITokenStore store,
        SessionRevoker sessions,
        IMessageBus bus,
        IAuditWriter audit,
        TimeProvider time,
        IOptions<AuthOptions> options) {
        if (!http.Request.HasFormContentType) {
            return OAuthResponses.Error(http, "invalid_request", "expected application/x-www-form-urlencoded");
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var grantType = (string?)form["grant_type"];
        var ct = http.RequestAborted;

        var auth = await authenticator.AuthenticateAsync(http.Request, form, http.RequestAborted).ConfigureAwait(false);
        if (auth.Client is not { } client) {
            await Denied(audit, grantType, null, auth.Error!.Error, ct).ConfigureAwait(false);
            return OAuthResponses.Error(http, auth.Error!, auth.UsedBasic);
        }
        if (grantType is null || !client.GrantTypes.Contains(grantType)) {
            await Denied(audit, grantType, client.ClientId, "unauthorized_client", ct).ConfigureAwait(false);
            return grantType is GrantTypes.AuthorizationCode or GrantTypes.RefreshToken or GrantTypes.ClientCredentials
                ? OAuthResponses.Error(http, "unauthorized_client", $"client may not use {grantType}")
                : OAuthResponses.Error(http, "unsupported_grant_type", "grant_type is missing or not supported");
        }
        if (form["resource"] is { Count: > 0 } resources
            && (resources.Count > 1 || !options.Value.IsMcpResource(resources[0]!))) {
            await Denied(audit, grantType, client.ClientId, "invalid_target", ct).ConfigureAwait(false);
            return OAuthResponses.Error(http, "invalid_target", "resource must be this server's MCP endpoint");
        }

        var result = grantType switch {
            GrantTypes.ClientCredentials => await ClientCredentialsAsync(client, form, issuer, ct).ConfigureAwait(false),
            GrantTypes.AuthorizationCode => await AuthorizationCodeAsync(client, form, issuer, store, time, SignInDevice.From(http), ct).ConfigureAwait(false),
            _ => await RefreshAsync(client, form, issuer, store, sessions, bus, SignInDevice.From(http), ct).ConfigureAwait(false),
        };

        if (result.Error is { } error) {
            await Denied(audit, grantType, client.ClientId, result.Reason ?? error.Error, ct).ConfigureAwait(false);
            return OAuthResponses.Error(http, error);
        }
        await audit.WriteAsync(new AuditEvent {
            Action = "auth.token.issued",
            Outcome = AuditOutcome.Success,
            Actor = result.Subject,
            ActorName = result.Name,
            ClientId = client.ClientId,
            Target = grantType,
        }, ct).ConfigureAwait(false);
        return OAuthResponses.Tokens(http, result.Tokens!);
    }

    private readonly record struct GrantResult(
        IssuedTokens? Tokens, string? Subject, string? Name, OAuthError? Error, string? Reason) {
        public static GrantResult Ok(IssuedTokens tokens, string subject, string? name = null) =>
            new(tokens, subject, name, null, null);

        public static GrantResult Fail(string error, string description, string? reason = null) =>
            new(null, null, null, new OAuthError(error, description), reason);
    }

    private static async ValueTask<GrantResult> ClientCredentialsAsync(
        OAuthClient client, IFormCollection form, TokenIssuer issuer, CancellationToken ct) {
        if (!Scopes.TryNarrow(form["scope"], client.Scopes, out var scopes)) {
            return GrantResult.Fail("invalid_scope", "requested scope is not allowed for this client");
        }
        var tokens = await issuer.IssueAccessAsync(client.Subject, client.ClientId, scopes, ct).ConfigureAwait(false);
        return GrantResult.Ok(tokens, client.Subject);
    }

    private static async ValueTask<GrantResult> AuthorizationCodeAsync(
        OAuthClient client, IFormCollection form, TokenIssuer issuer, ITokenStore store, TimeProvider time, SignInDevice device, CancellationToken ct) {
        string? code = form["code"];
        string? verifier = form["code_verifier"];
        string? redirectUri = form["redirect_uri"];
        if (string.IsNullOrEmpty(code) || string.IsNullOrEmpty(verifier) || string.IsNullOrEmpty(redirectUri)) {
            return GrantResult.Fail("invalid_request", "code, code_verifier and redirect_uri are required");
        }
        if (!Pkce.IsValidVerifier(verifier)) {
            return GrantResult.Fail("invalid_request", "code_verifier is malformed");
        }

        var grant = await store.TakeCodeAsync(TokenHash.Compute(code), ct).ConfigureAwait(false);
        if (grant is null || grant.ExpiresAt <= time.GetUtcNow()) {
            return GrantResult.Fail("invalid_grant", "code is invalid, expired or already used", "unknown_code");
        }
        if (!string.Equals(grant.ClientId, client.ClientId, StringComparison.Ordinal)) {
            return GrantResult.Fail("invalid_grant", "code was issued to another client", "client_mismatch");
        }
        if (!string.Equals(grant.RedirectUri.OriginalString, redirectUri, StringComparison.Ordinal)) {
            return GrantResult.Fail("invalid_grant", "redirect_uri does not match the authorization request", "redirect_mismatch");
        }
        if (!Pkce.Matches(verifier, grant.CodeChallenge)) {
            return GrantResult.Fail("invalid_grant", "PKCE verification failed", "pkce_mismatch");
        }

        var tokens = await issuer.IssuePairAsync(grant.Subject, grant.Name, client.ClientId, grant.Scopes, null, device, ct).ConfigureAwait(false);
        return GrantResult.Ok(tokens, grant.Subject, grant.Name);
    }

    private static async ValueTask<GrantResult> RefreshAsync(
        OAuthClient client, IFormCollection form, TokenIssuer issuer, ITokenStore store, SessionRevoker sessions, IMessageBus bus,
        SignInDevice device, CancellationToken ct) {
        string? refreshToken = form["refresh_token"];
        if (string.IsNullOrEmpty(refreshToken)) {
            return GrantResult.Fail("invalid_request", "refresh_token is required");
        }

        var redemption = await store.RedeemRefreshAsync(TokenHash.Compute(refreshToken), ct).ConfigureAwait(false);
        switch (redemption) {
            case { Status: RefreshRedemptionStatus.Reused, Grant: { } spent }:
                await bus.InvokeAsync(new RevokeTokenFamily(spent.FamilyId, spent.Subject, client.ClientId, "refresh_token_reuse"), ct)
                    .ConfigureAwait(false);
                return GrantResult.Fail("invalid_grant", "refresh token is invalid", "refresh_token_reuse");
            case { Status: RefreshRedemptionStatus.Redeemed, Grant: { } grant }:
                if (!string.Equals(grant.ClientId, client.ClientId, StringComparison.Ordinal)) {
                    await bus.InvokeAsync(new RevokeTokenFamily(grant.FamilyId, grant.Subject, client.ClientId, "client_mismatch"), ct)
                        .ConfigureAwait(false);
                    return GrantResult.Fail("invalid_grant", "refresh token is invalid", "client_mismatch");
                }
                if (!await sessions.ProviderExistsAsync(grant.Subject, ct).ConfigureAwait(false)) {
                    await bus.InvokeAsync(new RevokeTokenFamily(grant.FamilyId, grant.Subject, client.ClientId, "provider_removed"), ct)
                        .ConfigureAwait(false);
                    return GrantResult.Fail("invalid_grant", "refresh token is invalid", "provider_removed");
                }
                if (!Scopes.TryNarrow(form["scope"], grant.Scopes, out var scopes)) {
                    return GrantResult.Fail("invalid_scope", "requested scope exceeds the original grant");
                }
                var tokens = await issuer.IssuePairAsync(grant.Subject, grant.Name, client.ClientId, scopes, grant, device, ct).ConfigureAwait(false);
                return GrantResult.Ok(tokens, grant.Subject, grant.Name);
            default:
                return GrantResult.Fail("invalid_grant", "refresh token is invalid", "unknown_refresh_token");
        }
    }

    private static ValueTask Denied(IAuditWriter audit, string? grantType, string? clientId, string reason, CancellationToken ct) =>
        audit.WriteAsync(new AuditEvent {
            Action = "auth.token.denied",
            Outcome = AuditOutcome.Denied,
            ClientId = clientId,
            Target = grantType,
            Reason = reason,
        }, ct);
}
