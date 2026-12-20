using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>What Neti needs to know about a backend's authorization server.</summary>
internal sealed record UpstreamAuthorization(
    string Resource,
    string Issuer,
    Uri AuthorizationEndpoint,
    Uri TokenEndpoint,
    Uri? RegistrationEndpoint,
    Uri? RevocationEndpoint,
    bool ClientMetadataDocuments,
    bool IssParameter,
    IReadOnlyList<string> TokenAuthMethods,
    string? Scope);

/// <summary>
/// MCP authorization discovery: the backend's protected resource metadata (RFC 9728), then its authorization
/// server's metadata (RFC 8414 or OpenID discovery).
/// </summary>
internal sealed partial class UpstreamDiscovery(UpstreamHttp http, IOptions<ConnectionsOptions> options, TimeProvider time) {
    private const string ResourceMetadataPath = "/.well-known/oauth-protected-resource";
    private readonly ConcurrentDictionary<Guid, (Uri Url, UpstreamAuthorization Value, DateTimeOffset At)> _cache = new();

    public void Forget(Guid serverId) => _cache.TryRemove(serverId, out _);

    public async Task<UpstreamAuthorization> DiscoverAsync(McpServerInfo server, CancellationToken cancellationToken) {
        UpstreamAuthorization value;
        if (_cache.TryGetValue(server.Id, out var cached) && cached.Url == server.Url
            && time.GetUtcNow() - cached.At < options.Value.DiscoveryCacheDuration) {
            value = cached.Value;
        } else {
            value = await DiscoverUncachedAsync(server.Url, cancellationToken).ConfigureAwait(false);
            _cache[server.Id] = (server.Url, value, time.GetUtcNow());
        }
        if (server.Auth.Issuer is { } pinned && value.Issuer != pinned) {
            throw new UpstreamException($"The server sends users to {value.Issuer}, not to the configured authorization server {pinned}.");
        }
        return value;
    }

    private async Task<UpstreamAuthorization> DiscoverUncachedAsync(Uri server, CancellationToken cancellationToken) {
        var (metadataUrl, challengeScope) = await ProbeAsync(server, cancellationToken).ConfigureAwait(false);
        var candidates = new List<Uri>();
        if (metadataUrl is not null) {
            candidates.Add(metadataUrl);
        }
        var origin = server.GetLeftPart(UriPartial.Authority);
        var path = server.AbsolutePath.TrimEnd('/');
        if (path.Length > 0) {
            candidates.Add(new Uri(origin + ResourceMetadataPath + path));
        }
        candidates.Add(new Uri(origin + ResourceMetadataPath));

        JsonElement? resourceMetadata = null;
        foreach (var candidate in candidates.Where(UpstreamHttp.IsAllowedEndpoint).Distinct()) {
            var sameOrigin = string.Equals(candidate.GetLeftPart(UriPartial.Authority), origin, StringComparison.OrdinalIgnoreCase);
            resourceMetadata = await http.TryGetJsonAsync(candidate, cancellationToken, backend: sameOrigin).ConfigureAwait(false);
            if (resourceMetadata is not null) {
                break;
            }
        }
        if (resourceMetadata is not { } prm) {
            throw new UpstreamException("The server publishes no OAuth protected resource metadata, so Neti cannot find where users sign in.");
        }

        var resource = UpstreamHttp.String(prm, "resource");
        if (resource is null || !Covers(resource, server)) {
            throw new UpstreamException($"The server's protected resource metadata names a different resource ({resource ?? "none"}).");
        }
        var authorizationServers = UpstreamHttp.Strings(prm, "authorization_servers");
        var issuer = authorizationServers.Count > 0 ? authorizationServers[0] : null;
        if (issuer is null || !Uri.TryCreate(issuer, UriKind.Absolute, out var issuerUri) || !UpstreamHttp.IsAllowedEndpoint(issuerUri)) {
            throw new UpstreamException("The server's protected resource metadata names no usable authorization server.");
        }
        if (!options.Value.IsAllowedAuthorizationServer(issuer)) {
            throw new UpstreamException($"The server sends users to {issuer}, which is not an allowed authorization server.");
        }

        var authServer = await AuthorizationServerMetadataAsync(issuerUri, cancellationToken).ConfigureAwait(false);
        if (UpstreamHttp.String(authServer, "issuer") != issuer) {
            throw new UpstreamException("The authorization server's metadata names a different issuer.");
        }
        if (!UpstreamHttp.Strings(authServer, "code_challenge_methods_supported").Contains("S256", StringComparer.Ordinal)) {
            throw new UpstreamException("The authorization server does not advertise PKCE (S256), which MCP requires.");
        }
        var prmScopes = UpstreamHttp.Strings(prm, "scopes_supported");
        return new UpstreamAuthorization(
            resource,
            issuer,
            UpstreamHttp.RequiredEndpoint(authServer, "authorization_endpoint"),
            UpstreamHttp.RequiredEndpoint(authServer, "token_endpoint"),
            UpstreamHttp.Endpoint(authServer, "registration_endpoint"),
            UpstreamHttp.Endpoint(authServer, "revocation_endpoint"),
            authServer.TryGetProperty("client_id_metadata_document_supported", out var cimd) && cimd.ValueKind == JsonValueKind.True,
            authServer.TryGetProperty("authorization_response_iss_parameter_supported", out var iss) && iss.ValueKind == JsonValueKind.True,
            UpstreamHttp.Strings(authServer, "token_endpoint_auth_methods_supported"),
            challengeScope ?? (prmScopes.Count > 0 ? string.Join(' ', prmScopes) : null));
    }

    /// <summary>An unauthenticated initialize, for the 401 challenge that points at the resource metadata.</summary>
    private async Task<(Uri? MetadataUrl, string? Scope)> ProbeAsync(Uri server, CancellationToken cancellationToken) {
        using var request = new HttpRequestMessage(HttpMethod.Post, server) {
            Content = new StringContent(
                """{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"neti","version":"1.0"}}}""",
                Encoding.UTF8, "application/json"),
        };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("text/event-stream"));
        HttpResponseMessage response;
        try {
            response = await http.BackendClient.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancellationToken).ConfigureAwait(false);
        } catch (HttpRequestException) {
            throw new UpstreamException("The server could not be reached.");
        }
        using (response) {
            if (response.StatusCode != HttpStatusCode.Unauthorized) {
                return (null, null);
            }
            foreach (var challenge in response.Headers.WwwAuthenticate.Where(c => c.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase))) {
                var parameters = ChallengeParameters().Matches(challenge.Parameter ?? "")
                    .ToDictionary(m => m.Groups["name"].Value, m => m.Groups["quoted"].Success ? m.Groups["quoted"].Value : m.Groups["token"].Value,
                        StringComparer.OrdinalIgnoreCase);
                Uri? metadata = parameters.TryGetValue("resource_metadata", out var url) && Uri.TryCreate(url, UriKind.Absolute, out var parsed) ? parsed : null;
                return (metadata, parameters.GetValueOrDefault("scope"));
            }
            return (null, null);
        }
    }

    private async Task<JsonElement> AuthorizationServerMetadataAsync(Uri issuer, CancellationToken cancellationToken) {
        var origin = issuer.GetLeftPart(UriPartial.Authority);
        var path = issuer.AbsolutePath.TrimEnd('/');
        Uri[] candidates = path.Length > 0
            ? [
                new(origin + "/.well-known/oauth-authorization-server" + path),
                new(origin + "/.well-known/openid-configuration" + path),
                new(origin + path + "/.well-known/openid-configuration"),
            ]
            : [new(origin + "/.well-known/oauth-authorization-server"), new(origin + "/.well-known/openid-configuration")];
        foreach (var candidate in candidates) {
            if (await http.TryGetJsonAsync(candidate, cancellationToken).ConfigureAwait(false) is { } metadata) {
                return metadata;
            }
        }
        throw new UpstreamException($"The authorization server {issuer} publishes no metadata.");
    }

    /// <summary>The resource names the server or a parent of it, on the same origin.</summary>
    private static bool Covers(string resource, Uri server) {
        if (!Uri.TryCreate(resource, UriKind.Absolute, out var uri)
            || !string.Equals(uri.GetLeftPart(UriPartial.Authority), server.GetLeftPart(UriPartial.Authority), StringComparison.OrdinalIgnoreCase)) {
            return false;
        }
        var resourcePath = uri.AbsolutePath.TrimEnd('/');
        var serverPath = server.AbsolutePath.TrimEnd('/');
        return resourcePath.Length == 0 || serverPath == resourcePath
            || serverPath.StartsWith(resourcePath + "/", StringComparison.Ordinal);
    }

    [GeneratedRegex("""(?<name>[A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"(?<quoted>[^"]*)"|(?<token>[^\s,]+))""")]
    private static partial Regex ChallengeParameters();
}
