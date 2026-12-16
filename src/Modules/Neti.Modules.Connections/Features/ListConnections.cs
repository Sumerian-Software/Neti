using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>A person's connections, with connect and disconnect buttons.</summary>
internal static class ListConnections {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(ConnectionUrls.Area, HandleAsync).RequireAuthorization(NetiAuthorization.AccountPolicy);

    public static async Task<IResult> HandleAsync(
        HttpContext http, IMcpServerDirectory directory, ConnectionsStore store, IAntiforgery antiforgery) {
        var subject = ConnectFlow.Subject(http);
        var servers = (await directory.ListAsync(http.RequestAborted).ConfigureAwait(false))
            .Where(s => s.Enabled && s.Auth.Mode == McpAuthMode.OAuth).ToList();
        var db = await store.OpenAsync(http.RequestAborted).ConfigureAwait(false);
        Dictionary<Guid, UserTokenRecord> grants;
        await using (db.ConfigureAwait(false)) {
            grants = await db.UserTokens.AsNoTracking().Where(t => t.Subject == subject)
                .ToDictionaryAsync(t => t.ServerId, http.RequestAborted).ConfigureAwait(false);
        }

        var e = HtmlPage.Encoder;
        var tokens = antiforgery.GetAndStoreTokens(http);
        var hidden = $"<input type=\"hidden\" name=\"{e.Encode(tokens.FormFieldName)}\" value=\"{e.Encode(tokens.RequestToken ?? "")}\">";
        var body = new StringBuilder("<h1>Your connections</h1><p>Servers that act as you need your own sign-in. Signed in as ")
            .Append(e.Encode(http.User.FindFirst(NetiClaims.Name)?.Value ?? subject)).Append(".</p>");
        if (servers.Count == 0) {
            body.Append("<p>No server needs a connection.</p>");
        } else {
            body.Append("<ul class=\"items\">");
            foreach (var server in servers) {
                var grant = grants.GetValueOrDefault(server.Id);
                var connected = grant is not null && grant.ServerUrl == server.Url.ToString();
                var status = !connected ? "Not connected"
                    : grant!.State == TokenStates.Reconnect ? "Needs reconnecting"
                    : $"Connected {grant.ConnectedAt:yyyy-MM-dd}";
                body.Append("<li><div>").Append(e.Encode(server.DisplayName ?? server.Name))
                    .Append("<small>").Append(e.Encode(status)).Append("</small></div>");
                if (!connected || grant!.State == TokenStates.Reconnect) {
                    body.Append("<a class=\"button\" href=\"").Append(e.Encode(ConnectionUrls.Area + "/" + server.Name + "/connect"))
                        .Append("\">Connect</a>");
                }
                if (connected) {
                    body.Append("<form method=\"post\" action=\"").Append(e.Encode(ConnectionUrls.Area + "/" + server.Name + "/disconnect"))
                        .Append("\">").Append(hidden).Append("<button class=\"button secondary\" type=\"submit\">Disconnect</button></form>");
                }
                body.Append("</li>");
            }
            body.Append("</ul>");
        }
        body.Append("<form method=\"post\" action=\"").Append(e.Encode(NetiAuthorization.AccountSignOutPath)).Append("\">").Append(hidden)
            .Append("<button class=\"button secondary\" type=\"submit\">Sign out</button></form>");
        return HtmlPage.Render(http, "Your connections", body.ToString());
    }
}
