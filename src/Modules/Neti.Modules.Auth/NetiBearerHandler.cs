using System.Security.Claims;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Net.Http.Headers;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Auth;

internal sealed class NetiBearerOptions : AuthenticationSchemeOptions;

internal sealed class NetiBearerHandler(
    IOptionsMonitor<NetiBearerOptions> schemeOptions,
    ILoggerFactory loggerFactory,
    UrlEncoder encoder,
    AccessTokenValidator validator,
    IAuditWriter audit,
    AuditThrottle rejections,
    IOptions<AuthOptions> authOptions) : AuthenticationHandler<NetiBearerOptions>(schemeOptions, loggerFactory, encoder) {
    public const string SchemeName = "NetiBearer";
    private const string BearerPrefix = "Bearer ";

    protected override async Task<AuthenticateResult> HandleAuthenticateAsync() {
        string? header = Request.Headers.Authorization;
        if (header is null || !header.StartsWith(BearerPrefix, StringComparison.OrdinalIgnoreCase)) {
            return AuthenticateResult.NoResult();
        }
        var token = header.AsSpan(BearerPrefix.Length).Trim();
        if (token.IsEmpty) {
            return await RejectAsync(TokenRejection.Unknown).ConfigureAwait(false);
        }

        var (grant, rejection) = await validator.ValidateAsync(token.ToString(), Context.RequestAborted).ConfigureAwait(false);
        if (grant is null) {
            return await RejectAsync(rejection).ConfigureAwait(false);
        }

        var claims = new List<Claim>(4 + grant.Scopes.Count) {
            new(NetiClaims.Subject, grant.Subject),
            new(NetiClaims.ClientId, grant.ClientId),
        };
        if (grant.Name is not null) {
            claims.Add(new Claim(NetiClaims.Name, grant.Name));
        }
        if (grant.FamilyId is not null) {
            claims.Add(new Claim(NetiClaims.SignIn, grant.FamilyId));
        }
        foreach (var scope in grant.Scopes) {
            claims.Add(new Claim(NetiClaims.Scope, scope));
        }
        var identity = new ClaimsIdentity(claims, SchemeName, NetiClaims.Subject, null);
        return AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName));
    }

    protected override async Task HandleChallengeAsync(AuthenticationProperties properties) {
        var metadata = authOptions.Value.ResourceMetadataUri;
        var failed = (await HandleAuthenticateOnceSafeAsync().ConfigureAwait(false)).Failure is not null;
        Response.StatusCode = StatusCodes.Status401Unauthorized;
        Response.Headers[HeaderNames.WWWAuthenticate] = failed
            ? $"Bearer error=\"invalid_token\", resource_metadata=\"{metadata}\""
            : $"Bearer resource_metadata=\"{metadata}\"";
    }

    protected override async Task HandleForbiddenAsync(AuthenticationProperties properties) {
        await audit.WriteAsync(new AuditEvent {
            Action = "auth.forbidden",
            Outcome = AuditOutcome.Denied,
            Actor = Context.User.FindFirst(NetiClaims.Subject)?.Value,
            ActorName = Context.User.FindFirst(NetiClaims.Name)?.Value,
            ClientId = Context.User.FindFirst(NetiClaims.ClientId)?.Value,
            Target = Request.Path,
            Reason = "insufficient_scope",
        }, Context.RequestAborted).ConfigureAwait(false);
        Response.StatusCode = StatusCodes.Status403Forbidden;
        Response.Headers[HeaderNames.WWWAuthenticate] =
            $"Bearer error=\"insufficient_scope\", scope=\"{AuthOptions.McpScope}\", resource_metadata=\"{authOptions.Value.ResourceMetadataUri}\"";
    }

    private async Task<AuthenticateResult> RejectAsync(TokenRejection rejection) {
        var reason = rejection switch {
            TokenRejection.Expired => "expired",
            TokenRejection.WrongAudience => "wrong_audience",
            _ => "unknown_token",
        };
        if (rejections.ShouldRecord($"{RateLimitKeys.ClientIp(Context)} {reason}")) {
            await audit.WriteAsync(new AuditEvent {
                Action = "auth.token.rejected",
                Outcome = AuditOutcome.Denied,
                Target = Request.Path,
                Reason = reason,
            }, Context.RequestAborted).ConfigureAwait(false);
        }
        return AuthenticateResult.Fail(reason);
    }
}
