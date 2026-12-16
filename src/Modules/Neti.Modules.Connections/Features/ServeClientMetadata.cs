using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Neti's client metadata document for one server, served at its client id URL.</summary>
internal static class ServeClientMetadata {
    public static void Map(IEndpointRouteBuilder endpoints) =>
        endpoints.MapGet(ConnectionUrls.Path("{server}", "client.json"), HandleAsync)
            .AllowAnonymous().RequireRateLimiting(ConnectionsModule.RateLimitPolicy);

    public static async Task<IResult> HandleAsync(string server, HttpContext http, IMcpServerDirectory directory, ConnectionUrls urls) =>
        urls.CanServeClientMetadata && await ConnectFlow.FindAsync(directory, server, http.RequestAborted).ConfigureAwait(false) is not null
            ? Results.Json(ClientMetadataDocument.For(urls, server), ClientMetadataDocument.Json)
            : Results.NotFound();
}

/// <summary>The document's content.</summary>
internal static class ClientMetadataDocument {
    public static JsonObject For(ConnectionUrls urls, string server) => new() {
        ["client_id"] = urls.ClientMetadata(server),
        ["client_name"] = "Neti",
        ["client_uri"] = urls.Base.GetLeftPart(UriPartial.Authority),
        ["redirect_uris"] = new JsonArray(urls.Callback(server)),
        ["grant_types"] = new JsonArray("authorization_code", "refresh_token"),
        ["response_types"] = new JsonArray("code"),
        ["token_endpoint_auth_method"] = AuthMethods.None,
    };

    public static JsonSerializerOptions Json { get; } = new(JsonSerializerDefaults.Web);
}
