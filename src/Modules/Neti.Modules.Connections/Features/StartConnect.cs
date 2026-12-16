using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Sends a signed-in person to the server's authorization server, with state and PKCE kept in a per-server cookie.</summary>
internal static class StartConnect {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(ConnectionUrls.Path("{server}", "connect"), HandleAsync)
            .RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(ConnectionsModule.RateLimitPolicy);

    public static async Task<IResult> HandleAsync(
        string server, HttpContext http, IMcpServerDirectory directory, UpstreamDiscovery discovery, UpstreamClients clients,
        ISecretProtector protector, IDataProtectionProvider dataProtection, ConnectionUrls urls, IAuditWriter audit,
        IOptions<ConnectionsOptions> options, TimeProvider time) {
        var ct = http.RequestAborted;
        var info = await ConnectFlow.FindAsync(directory, server, ct).ConfigureAwait(false);
        if (info is null) {
            return HtmlPage.Message(http, "Unknown server", "No enabled server by that name needs a connection.", StatusCodes.Status404NotFound);
        }
        if (!protector.IsAvailable) {
            return HtmlPage.Message(http, "Connections unavailable",
                "Neti has no key to store tokens with (Neti:Secrets:Keys). Ask an administrator.", StatusCodes.Status503ServiceUnavailable);
        }

        UpstreamAuthorization auth;
        UpstreamClient client;
        try {
            auth = await discovery.DiscoverAsync(info, ct).ConfigureAwait(false);
            client = await clients.ResolveAsync(info, auth, ct).ConfigureAwait(false);
        } catch (Exception ex) when (ex is UpstreamException or HttpRequestException or TaskCanceledException && !ct.IsCancellationRequested) {
            discovery.Forget(info.Id);
            return await ConnectFlow.FailedAsync(http, audit, info, ex is UpstreamException ? ex.Message : ConnectFlow.Unreachable(ex)).ConfigureAwait(false);
        }

        var state = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var flow = new ConnectFlow.Flow(state, verifier, info.Id, ConnectFlow.Subject(http), auth.Issuer, client.ClientId, time.GetUtcNow() + options.Value.FlowLifetime);
        http.Response.Cookies.Append(ConnectFlow.FlowCookie, dataProtection.CreateProtector(ConnectFlow.FlowPurpose).Protect(JsonSerializer.Serialize(flow)),
            new CookieOptions {
                Path = ConnectionUrls.Path(info.Name, "callback"),
                HttpOnly = true,
                Secure = true,
                SameSite = SameSiteMode.Lax,
                MaxAge = options.Value.FlowLifetime,
                IsEssential = true,
            });

        var query = new Dictionary<string, string?> {
            ["response_type"] = "code",
            ["client_id"] = client.ClientId,
            ["redirect_uri"] = urls.Callback(info.Name),
            ["state"] = state,
            ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(verifier))),
            ["code_challenge_method"] = "S256",
            ["resource"] = auth.Resource,
        };
        if ((info.Auth.Scopes ?? auth.Scope) is { Length: > 0 } scope) {
            query["scope"] = scope;
        }
        return Results.Redirect(QueryHelpers.AddQueryString(auth.AuthorizationEndpoint.ToString(), query));
    }
}
