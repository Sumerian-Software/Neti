using System.Security.Cryptography;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.Connections;

/// <summary>Deletes a person's grant at a server and revokes it there when the server supports it.</summary>
internal static class Disconnect {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapPost(ConnectionUrls.Path("{server}", "disconnect"), HandleAsync)
            .RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(ConnectionsModule.RateLimitPolicy)
            .WithMetadata(new RequireAntiforgeryTokenAttribute());

    public static async Task<IResult> HandleAsync(
        string server, HttpContext http, IMcpServerDirectory directory, ConnectionsStore store, UpstreamClients clients,
        UpstreamTokens tokens, ISecretProtector protector, IAntiforgery antiforgery, UserTokenCache cache, IMessageBus bus, IAuditWriter audit) {
        var ct = http.RequestAborted;
        if (!await AntiforgeryCheck.IsValidAsync(http, antiforgery).ConfigureAwait(false)) {
            return HtmlPage.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var subject = ConnectFlow.Subject(http);
        var info = (await directory.ListAsync(ct).ConfigureAwait(false)).FirstOrDefault(s => s.Name == server);
        if (info is null) {
            return Results.Redirect(ConnectionUrls.Area);
        }
        UserTokenRecord? grant;
        var db = await store.OpenAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            grant = await db.UserTokens.FirstOrDefaultAsync(t => t.Subject == subject && t.ServerId == info.Id, ct).ConfigureAwait(false);
            if (grant is null) {
                return Results.Redirect(ConnectionUrls.Area);
            }
            db.UserTokens.Remove(grant);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
        cache.Forget(subject, info.Id);
        await bus.PublishAsync(new UserConnectionChanged(subject, info.Id)).ConfigureAwait(false);

        var revoked = "not supported";
        if (grant.RevocationEndpoint is { } endpoint) {
            try {
                var client = await clients.ForGrantAsync(grant, ct).ConfigureAwait(false);
                var (token, hint) = grant.RefreshToken is { } refresh
                    ? (protector.Unprotect(refresh, UserConnections.Context("refresh", grant)), "refresh_token")
                    : (protector.Unprotect(grant.AccessToken, UserConnections.Context("access", grant)), "access_token");
                await tokens.RevokeAsync(new Uri(endpoint), client, token, hint, ct).ConfigureAwait(false);
                revoked = "revoked";
            } catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or CryptographicException) {
                revoked = "revocation failed";
            }
        }
        await audit.WriteAsync(new AuditEvent {
            Action = "connections.disconnected",
            Outcome = AuditOutcome.Success,
            Actor = subject,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            Target = info.Name,
            Reason = revoked,
        }, ct).ConfigureAwait(false);
        return Results.Redirect(ConnectionUrls.Area);
    }
}
