using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;
using Wolverine;

namespace Neti.Modules.Connections;

/// <summary>
/// The browser side: a signed-in person connects their own account at a backend's authorization server
/// (authorization code with PKCE and a resource indicator), sees their connections, and disconnects.
/// </summary>
internal static class ConnectEndpoints {
    private const string FlowCookie = "neti.connect";
    private const string FlowPurpose = "neti.connections.flow";

    private sealed record Flow(
        string State, string Verifier, Guid ServerId, string Subject, string Issuer, string ClientId, DateTimeOffset ExpiresAt);

    public static async Task<IResult> ListAsync(
        HttpContext http, IMcpServerDirectory directory, ConnectionsStore store, IAntiforgery antiforgery) {
        var subject = Subject(http);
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

    public static async Task<IResult> StartAsync(
        string server, HttpContext http, IMcpServerDirectory directory, UpstreamDiscovery discovery, UpstreamClients clients,
        ISecretProtector protector, IDataProtectionProvider dataProtection, ConnectionUrls urls, IAuditWriter audit,
        IOptions<ConnectionsOptions> options, TimeProvider time) {
        var ct = http.RequestAborted;
        var info = await FindAsync(directory, server, ct).ConfigureAwait(false);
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
            return await FailedAsync(http, audit, info, ex is UpstreamException ? ex.Message : Unreachable(ex)).ConfigureAwait(false);
        }

        var state = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var verifier = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(32));
        var flow = new Flow(state, verifier, info.Id, Subject(http), auth.Issuer, client.ClientId, time.GetUtcNow() + options.Value.FlowLifetime);
        http.Response.Cookies.Append(FlowCookie, dataProtection.CreateProtector(FlowPurpose).Protect(JsonSerializer.Serialize(flow)),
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

    public static async Task<IResult> CallbackAsync(
        string server, HttpContext http, IMcpServerDirectory directory, UpstreamDiscovery discovery, UpstreamClients clients, UpstreamTokens tokens,
        UserConnections connections, ConnectionsStore store, IDataProtectionProvider dataProtection, ConnectionUrls urls,
        IMessageBus bus, IAuditWriter audit, TimeProvider time) {
        var ct = http.RequestAborted;
        var query = http.Request.Query;
        string? state = query["state"];
        if (string.IsNullOrEmpty(state) || state.Length > 64 || ReadFlow(http, dataProtection) is not { } flow
            || !CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(flow.State), Encoding.ASCII.GetBytes(state))
            || flow.ExpiresAt < time.GetUtcNow()) {
            return HtmlPage.Message(http, "Connection did not complete", "It took too long or was started elsewhere. Start again.",
                StatusCodes.Status400BadRequest);
        }
        http.Response.Cookies.Delete(FlowCookie, new CookieOptions { Path = ConnectionUrls.Path(server, "callback"), Secure = true });

        var subject = Subject(http);
        var info = (await directory.ListAsync(ct).ConfigureAwait(false))
            .FirstOrDefault(s => s.Id == flow.ServerId && s.Name == server && s.Enabled && s.Auth.Mode == McpAuthMode.OAuth);
        if (info is null) {
            return HtmlPage.Message(http, "Unknown server", "The server was removed or changed while you were signing in.", StatusCodes.Status404NotFound);
        }
        if (flow.Subject != subject) {
            return await FailedAsync(http, audit, info, "signed-in user changed during the connection", AuditOutcome.Denied).ConfigureAwait(false);
        }
        if (query["error"].ToString() is { Length: > 0 } error) {
            return await FailedAsync(http, audit, info, $"authorization server: {Trim(error)} {Trim(query["error_description"])}".TrimEnd(),
                AuditOutcome.Denied).ConfigureAwait(false);
        }

        try {
            var auth = await discovery.DiscoverAsync(info, ct).ConfigureAwait(false);
            if (auth.Issuer != flow.Issuer) {
                throw new UpstreamException("The server's authorization server changed while you were signing in.");
            }
            var client = await clients.ResolveAsync(info, auth, ct).ConfigureAwait(false);
            if (client.ClientId != flow.ClientId) {
                throw new UpstreamException("Neti's client at the authorization server changed while you were signing in.");
            }
            string? iss = query["iss"];
            if (iss is not null ? iss != auth.Issuer : auth.IssParameter || client.Kind == ClientKinds.MetadataDocument) {
                throw new UpstreamException("The response did not come from the server's authorization server (iss mismatch).");
            }
            string? code = query["code"];
            if (string.IsNullOrEmpty(code)) {
                throw new UpstreamException("The authorization server returned no code.");
            }
            var response = await tokens.RequestAsync(auth.TokenEndpoint, client, new Dictionary<string, string> {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["redirect_uri"] = urls.Callback(info.Name),
                ["code_verifier"] = flow.Verifier,
                ["resource"] = auth.Resource,
            }, ct).ConfigureAwait(false);
            await StoreAsync(store, connections, info, auth, client, response, subject, http.User.FindFirst(NetiClaims.Name)?.Value, time, ct)
                .ConfigureAwait(false);
        } catch (Exception ex) when (ex is UpstreamException or UpstreamTokenException or HttpRequestException
                                         or TaskCanceledException && !ct.IsCancellationRequested) {
            return await FailedAsync(http, audit, info, ex is HttpRequestException or TaskCanceledException ? Unreachable(ex) : ex.Message)
                .ConfigureAwait(false);
        }

        await bus.PublishAsync(new UserConnectionChanged(subject, info.Id)).ConfigureAwait(false);
        await audit.WriteAsync(new AuditEvent {
            Action = "connections.connected",
            Outcome = AuditOutcome.Success,
            Actor = subject,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            Target = info.Name,
        }, ct).ConfigureAwait(false);
        var e = HtmlPage.Encoder;
        return HtmlPage.Render(http, "Connected", $"""
            <h1>Connected to {e.Encode(info.DisplayName ?? info.Name)}</h1>
            <p>Go back to your app and try again. Some apps only pick up new tools in a new conversation.</p>
            <a class="button secondary" href="{ConnectionUrls.Area}">Your connections</a>
            """);
    }

    public static async Task<IResult> DisconnectAsync(
        string server, HttpContext http, IMcpServerDirectory directory, ConnectionsStore store, UpstreamClients clients,
        UpstreamTokens tokens, ISecretProtector protector, IAntiforgery antiforgery, IMessageBus bus, IAuditWriter audit) {
        var ct = http.RequestAborted;
        if (!await AntiforgeryCheck.IsValidAsync(http, antiforgery).ConfigureAwait(false)) {
            return HtmlPage.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var subject = Subject(http);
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

    public static async Task<IResult> ClientMetadataAsync(string server, HttpContext http, IMcpServerDirectory directory, ConnectionUrls urls) =>
        urls.CanServeClientMetadata && await FindAsync(directory, server, http.RequestAborted).ConfigureAwait(false) is not null
            ? Results.Json(ClientMetadataDocument.For(urls, server), ClientMetadataDocument.Json)
            : Results.NotFound();

    internal static async Task StoreAsync(
        ConnectionsStore store, UserConnections connections, McpServerInfo server, UpstreamAuthorization auth, UpstreamClient client,
        UpstreamTokenResponse response, string subject, string? userName, TimeProvider time, CancellationToken ct) {
        var db = await store.OpenAsync(ct).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            await db.UserTokens.Where(t => t.Subject == subject && t.ServerId == server.Id).ExecuteDeleteAsync(ct).ConfigureAwait(false);
            var grant = new UserTokenRecord {
                Subject = subject,
                ServerId = server.Id,
                ServerUrl = server.Url.ToString(),
                Issuer = auth.Issuer,
                Resource = auth.Resource,
                TokenEndpoint = auth.TokenEndpoint.ToString(),
                RevocationEndpoint = auth.RevocationEndpoint?.ToString(),
                ClientKind = client.Kind,
                ClientId = client.ClientId,
                AuthMethod = client.AuthMethod,
                UserName = userName is { Length: > 256 } ? userName[..256] : userName,
                ConnectedAt = time.GetUtcNow(),
            };
            connections.Apply(grant, response, time.GetUtcNow());
            db.UserTokens.Add(grant);
            await db.SaveChangesAsync(ct).ConfigureAwait(false);
        }
    }

    private static async Task<McpServerInfo?> FindAsync(IMcpServerDirectory directory, string name, CancellationToken ct) =>
        (await directory.ListAsync(ct).ConfigureAwait(false)).FirstOrDefault(s => s.Name == name && s.Enabled && s.Auth.Mode == McpAuthMode.OAuth);

    private static Flow? ReadFlow(HttpContext http, IDataProtectionProvider dataProtection) {
        if (!http.Request.Cookies.TryGetValue(FlowCookie, out var value) || value is null) {
            return null;
        }
        try {
            return JsonSerializer.Deserialize<Flow>(dataProtection.CreateProtector(FlowPurpose).Unprotect(value));
        } catch (Exception ex) when (ex is CryptographicException or JsonException) {
            return null;
        }
    }

    private static string Subject(HttpContext http) =>
        http.User.FindFirst(NetiClaims.Subject)?.Value ?? throw new InvalidOperationException("Account pages require a signed-in user.");

    private static string Unreachable(Exception ex) => $"The authorization server could not be reached ({Trim(ex.GetBaseException().Message)}).";

    private static string Trim(string? value) => value is null ? "" : value.Length > 200 ? value[..200] : value;

    private static async Task<IResult> FailedAsync(
        HttpContext http, IAuditWriter audit, McpServerInfo server, string reason, AuditOutcome outcome = AuditOutcome.Failure) {
        await audit.WriteAsync(new AuditEvent {
            Action = "connections.connect.failed",
            Outcome = outcome,
            Actor = http.User.FindFirst(NetiClaims.Subject)?.Value,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            Target = server.Name,
            Reason = reason,
        }, http.RequestAborted).ConfigureAwait(false);
        return HtmlPage.Render(http, "Connection failed", $"""
            <h1>Could not connect {HtmlEncoder.Default.Encode(server.DisplayName ?? server.Name)}</h1>
            <p>{HtmlEncoder.Default.Encode(reason)}</p>
            <a class="button secondary" href="{ConnectionUrls.Area}">Your connections</a>
            """, outcome == AuditOutcome.Denied ? StatusCodes.Status400BadRequest : StatusCodes.Status502BadGateway);
    }
}
