using System.Collections.Concurrent;
using System.Net;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>Requests and holds this node's client credentials tokens, one per server and only in memory.</summary>
internal sealed partial class ServerTokens(
    RegistryServers servers, UpstreamTokens tokens, IAuditWriter audit, IOptions<ConnectionsOptions> options, TimeProvider time,
    ILogger<ServerTokens> logger) : IServerTokens {
    private readonly ConcurrentDictionary<Guid, Slot> _slots = new();
    private readonly AuditThrottle _audited = new(time);

    public async ValueTask<ServerAccess> GetAccessAsync(McpServerInfo server, string? rejected, CancellationToken cancellationToken) {
        var slot = _slots.GetOrAdd(server.Id, _ => new Slot());
        if (Usable(slot.Token, server, rejected) is { } ready) {
            return ready;
        }
        await slot.Gate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try {
            if (Usable(slot.Token, server, rejected) is { } raced) {
                return raced;
            }
            slot.Token = null;
            var response = await RequestAsync(server, cancellationToken).ConfigureAwait(false);
            slot.Token = new Token(response.AccessToken, server.Version, ReplaceAt(response.ExpiresIn));
            LogIssued(logger, server.Name);
            return new ServerAccess(response.AccessToken, null);
        } catch (Exception ex) when (!cancellationToken.IsCancellationRequested) {
            var reason = ex switch {
                UpstreamTokenException or UpstreamException => ex.Message,
                HttpRequestException { StatusCode: { } status } => $"The token endpoint answered {(int)status}.",
                HttpRequestException => "The token endpoint could not be reached.",
                OperationCanceledException => "The token endpoint did not answer in time.",
                _ => "The sign-in failed; see Neti's log.",
            };
            reason = reason.Length > 500 ? reason[..500] : reason;
            LogFailed(logger, ex, server.Name);
            if (_audited.ShouldRecord($"{server.Id} {reason}")) {
                await audit.WriteAsync(new AuditEvent {
                    Action = "connections.server_token.failed",
                    Outcome = AuditOutcome.Failure,
                    Target = server.Name,
                    Reason = reason,
                }, cancellationToken).ConfigureAwait(false);
            }
            return new ServerAccess(null, reason);
        } finally {
            slot.Gate.Release();
        }
    }

    private async Task<UpstreamTokenResponse> RequestAsync(McpServerInfo server, CancellationToken cancellationToken) {
        if (server.Auth is not { Mode: McpAuthMode.ClientCredentials, TokenEndpoint: { } tokenEndpoint, ClientId: { } clientId }
            || await servers.GetClientSecretAsync(server.Id, cancellationToken).ConfigureAwait(false) is not { } secret) {
            throw new UpstreamException("The server has no client id and secret to sign in with.");
        }
        var parameters = new Dictionary<string, string> { ["grant_type"] = "client_credentials" };
        if (server.Auth.Scopes is { } scopes) {
            parameters["scope"] = scopes;
        }
        if (server.Auth.Audience is { } audience) {
            // Auth0 reads "audience"; RFC 8707 servers read "resource".
            parameters["audience"] = audience;
            parameters["resource"] = audience;
        }
        var endpoint = new Uri(tokenEndpoint);
        try {
            return await SendAsync(AuthMethods.Basic).ConfigureAwait(false);
        } catch (Exception ex) when (MayWantPost(ex)) {
            try {
                return await SendAsync(AuthMethods.Post).ConfigureAwait(false);
            } catch (Exception second) when (MayWantPost(second)) {
                throw ex;
            }
        }

        Task<UpstreamTokenResponse> SendAsync(string method) => tokens.RequestAsync(
            endpoint, new UpstreamClient(ClientKinds.Configured, clientId, secret, method), parameters, cancellationToken, chosenByAdministrator: true);
    }

    /// <summary>Some authorization servers take the client secret only in the form, and say so in different ways.</summary>
    private static bool MayWantPost(Exception error) => error switch {
        UpstreamTokenException e => e.Error is "invalid_client" or "invalid_request" or "unauthorized_client",
        HttpRequestException e => e.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized,
        _ => false,
    };

    /// <summary>A token that lives no longer than the refresh margin is still used for half its life.</summary>
    private DateTimeOffset? ReplaceAt(TimeSpan? expiresIn) {
        if (expiresIn is not { } life) {
            return null;
        }
        var margin = options.Value.RefreshAhead < life / 2 ? options.Value.RefreshAhead : life / 2;
        return time.GetUtcNow() + life - margin;
    }

    private ServerAccess? Usable(Token? token, McpServerInfo server, string? rejected) =>
        token is not null && token.Version == server.Version && token.Value != rejected && (token.ReplaceAt is not { } at || at > time.GetUtcNow())
            ? new ServerAccess(token.Value, null)
            : null;

    private sealed record Token(string Value, uint Version, DateTimeOffset? ReplaceAt);

    private sealed class Slot {
        public SemaphoreSlim Gate { get; } = new(1, 1);

        public volatile Token? Token;
    }

    [LoggerMessage(Level = LogLevel.Debug, Message = "Signed in to {Server} with its client credentials")]
    private static partial void LogIssued(ILogger logger, string server);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Could not sign in to {Server} with its client credentials")]
    private static partial void LogFailed(ILogger logger, Exception ex, string server);
}
