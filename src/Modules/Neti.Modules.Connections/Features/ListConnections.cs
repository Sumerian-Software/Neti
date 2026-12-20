using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;
using Neti.Modules.Connections.Pages;
using Neti.Modules.Registry.Contracts;
using Neti.Web;
using Wolverine;

namespace Neti.Modules.Connections;

/// <summary>A person's connections, with connect and disconnect buttons.</summary>
internal static class ListConnections {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(ConnectionUrls.Area, HandleAsync).RequireAuthorization(NetiAuthorization.AccountPolicy);

    public static async Task<IResult> HandleAsync(HttpContext http, RegistryServers directory, ConnectionsStore store, IMessageBus bus) {
        var subject = ConnectFlow.Subject(http);
        var servers = (await directory.ListAsync(http.RequestAborted).ConfigureAwait(false))
            .Where(s => s.Enabled && s.Auth.Mode == McpAuthMode.OAuth).ToList();
        var db = await store.OpenAsync(http.RequestAborted).ConfigureAwait(false);
        Dictionary<Guid, UserTokenRecord> grants;
        await using (db.ConfigureAwait(false)) {
            grants = await db.UserTokens.AsNoTracking().Where(t => t.Subject == subject)
                .ToDictionaryAsync(t => t.ServerId, http.RequestAborted).ConfigureAwait(false);
        }
        var usable = (await bus.InvokeAsync<UsableServers>(new GetUsableServers(subject, [.. servers.Select(s => s.Id)]), http.RequestAborted)
            .ConfigureAwait(false)).ServerIds.ToHashSet();

        var rows = servers.Where(s => usable.Contains(s.Id) || grants.ContainsKey(s.Id)).Select(server => {
            var grant = grants.GetValueOrDefault(server.Id);
            if (!usable.Contains(server.Id)) {
                return new ConnectionRow(server.DisplayName ?? server.Name, "No longer available to you", null,
                    ConnectionUrls.Area + "/" + server.Name + "/disconnect");
            }
            var connected = grant is not null && grant.ServerUrl == server.Url.ToString();
            var status = !connected ? "Not connected"
                : grant!.State == TokenStates.Reconnect ? "Needs reconnecting"
                : $"Connected {grant.ConnectedAt:yyyy-MM-dd}";
            return new ConnectionRow(server.DisplayName ?? server.Name, status,
                !connected || grant!.State == TokenStates.Reconnect ? ConnectionUrls.Area + "/" + server.Name + "/connect" : null,
                connected ? ConnectionUrls.Area + "/" + server.Name + "/disconnect" : null);
        }).ToList();
        return ServerPages.Render<ConnectionsPage>(http, new Dictionary<string, object?> {
            [nameof(ConnectionsPage.UserName)] = http.User.FindFirst(NetiClaims.Name)?.Value ?? subject,
            [nameof(ConnectionsPage.Rows)] = rows,
        });
    }
}
