using System.Globalization;
using Neti.Abstractions.Audit;
using Neti.Modules.Auth.Contracts;
using Wolverine;

namespace Neti.Modules.Auth;

/// <summary>Signs a person out of every MCP client.</summary>
public static class RevokePersonSessionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonSessionsRevoked> Handle(RevokePersonSessions command, SessionRevoker sessions, AuditScope audit,
        IMessageContext messaging, CancellationToken cancellationToken) {
        var count = await sessions.RevokeSubjectAsync(command.Subject, messaging, cancellationToken).ConfigureAwait(false);
        audit.Changed(command.Subject, count.ToString(CultureInfo.InvariantCulture));
        return new(count);
    }
}

/// <summary>Answers whether a browser sign-in still counts after the person may have been signed out everywhere.</summary>
public static class IsSignInCurrentHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<SignInCurrent> Handle(IsSignInCurrent query, SessionRevoker sessions, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(sessions);
        return new(await sessions.IsCurrentAsync(query.Subject, DateTimeOffset.FromUnixTimeSeconds(query.SignedInAt), cancellationToken).ConfigureAwait(false));
    }
}

/// <summary>Answers whether an AI client sign-in still counts, or ended or was revoked.</summary>
public static class IsClientSignInCurrentHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<SignInCurrent> Handle(IsClientSignInCurrent query, ITokenStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(store);
        return new((await store.FamiliesOfAsync(query.Subject, cancellationToken).ConfigureAwait(false)).Contains(query.SignInId, StringComparer.Ordinal));
    }
}

/// <summary>Counts a person's active sessions.</summary>
public static class CountPersonSessionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonSessionCount> Handle(CountPersonSessions query, ITokenStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(store);
        return new((await store.FamiliesOfAsync(query.Subject, cancellationToken).ConfigureAwait(false)).Count);
    }
}

/// <summary>Lists a person's active sign-ins with readable client names.</summary>
public static class ListPersonSessionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonSessionList> Handle(ListPersonSessions query, SessionRevoker sessions, ClientNames clients, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(clients);
        var list = await sessions.ListAsync(query.Subject, cancellationToken).ConfigureAwait(false);
        var items = new List<PersonSessionInfo>(list.Count);
        var known = new Dictionary<string, (string Name, bool Hosted)>(StringComparer.Ordinal);
        foreach (var (id, grant, started, used) in list) {
            var clientId = grant?.ClientId ?? "";
            if (!known.TryGetValue(clientId, out var client)) {
                client = await clients.DescribeAsync(clientId, cancellationToken).ConfigureAwait(false);
                known[clientId] = client;
            }
            items.Add(new(id, clientId, client.Name, grant?.Device, grant?.Address, started, used, client.Hosted));
        }
        return new(items);
    }
}

/// <summary>Ends several of a person's sign-ins.</summary>
public static class EndPersonClientSessionsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonClientSessionsEnded> Handle(EndPersonClientSessions command, SessionRevoker sessions, AuditScope audit,
        IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(sessions);
        ArgumentNullException.ThrowIfNull(audit);
        var count = 0;
        foreach (var id in command.SessionIds.Distinct(StringComparer.Ordinal)) {
            if (await sessions.RevokeOneAsync(command.Subject, id, messaging, cancellationToken).ConfigureAwait(false)) {
                count++;
            }
        }
        audit.Changed(command.Subject, $"{count} of {command.SessionIds.Count} sessions");
        return new(count);
    }
}

/// <summary>Readable names for OAuth clients. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class ClientNames {
    private readonly ClientResolver _clients;

    internal ClientNames(ClientResolver clients) => _clients = clients;

    /// <summary>
    /// The client's name (or its metadata document's host, or its id), and whether it is hosted: every redirect goes to a
    /// public web address, so its token calls come from the vendor's servers rather than the person's device.
    /// </summary>
    public async ValueTask<(string Name, bool Hosted)> DescribeAsync(string clientId, CancellationToken cancellationToken) {
        if (string.IsNullOrEmpty(clientId)) {
            return ("unknown client", false);
        }
        var fallback = Uri.TryCreate(clientId, UriKind.Absolute, out var id) ? id.Host : clientId;
        try {
            if (await _clients.FindAsync(clientId, cancellationToken).ConfigureAwait(false) is { } client) {
                var hosted = client.RedirectUris.Count > 0 && client.RedirectUris.All(IsPublicWeb);
                return (client.Name is { Length: > 0 } name ? name : fallback, hosted);
            }
        } catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) {
        }
        return (fallback, false);
    }

    private static bool IsPublicWeb(string redirect) =>
        Uri.TryCreate(redirect, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps && !uri.IsLoopback
        && !uri.Host.Equals("localhost", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Looks up names for an identity provider's group IDs.</summary>
public static class DescribeProviderGroupsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ProviderGroupNames> Handle(DescribeProviderGroups query, EntraGroupNames groups, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(groups);
        var result = await groups.DescribeAsync(query.Provider, query.Ids, cancellationToken).ConfigureAwait(false);
        return new(result.Names, result.Problem);
    }
}

/// <summary>Searches identity-provider groups by name.</summary>
public static class SearchProviderGroupsHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ProviderGroupMatches> Handle(SearchProviderGroups query, EntraGroupNames groups, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(groups);
        var (found, available, problem) = await groups.SearchAsync(query.Text, query.Provider, cancellationToken).ConfigureAwait(false);
        return new([.. found.Select(g => new ProviderGroupMatch(g.Id, g.Name))], available, problem);
    }
}
