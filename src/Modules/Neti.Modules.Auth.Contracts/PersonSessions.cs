using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Auth.Contracts;

/// <summary>Signs a person out of every MCP client by revoking all their tokens. Replies <see cref="PersonSessionsRevoked"/>.</summary>
public sealed record RevokePersonSessions(string Subject, string ActorSubject, string? ActorName) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "auth.sessions.revoked";

    IAuditActor? IAuditedCommand.AuditActor => new ChangeActor(ActorSubject, ActorName);

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Whether a browser sign-in made at this time (Unix seconds) still counts. Replies <see cref="SignInCurrent"/>.</summary>
public sealed record IsSignInCurrent(string Subject, long SignedInAt);

/// <summary>Whether a person's AI client sign-in still holds tokens that work. Replies <see cref="SignInCurrent"/>.</summary>
public sealed record IsClientSignInCurrent(string Subject, string SignInId);

/// <summary>Whether the sign-in still counts.</summary>
public sealed record SignInCurrent(bool Current);

/// <summary>How many of the person's sessions were revoked.</summary>
public sealed record PersonSessionsRevoked(int Count);

/// <summary>How many sessions (AI client sign-ins) a person holds. Replies <see cref="PersonSessionCount"/>.</summary>
public sealed record CountPersonSessions(string Subject);

/// <summary>The number of a person's active sessions.</summary>
public sealed record PersonSessionCount(int Count);

/// <summary>A person's active AI client sign-ins. Replies <see cref="PersonSessionList"/>.</summary>
public sealed record ListPersonSessions(string Subject);

/// <summary>Active sign-ins, most recently used first.</summary>
public sealed record PersonSessionList(IReadOnlyList<PersonSessionInfo> Items);

/// <summary>
/// One AI client sign-in: the client, the app and address it last refreshed from, when it started and when it last refreshed.
/// Hosted is true when the client runs on its vendor's servers, so the device and address are the vendor's, not the person's.
/// </summary>
public sealed record PersonSessionInfo(
    string Id, string ClientId, string Client, string? Device, string? Address, DateTimeOffset? StartedAt, DateTimeOffset? LastUsedAt, bool Hosted = false);

/// <summary>Ends several of a person's sign-ins, such as every one in one AI client. Replies <see cref="PersonClientSessionsEnded"/>.</summary>
public sealed record EndPersonClientSessions(string Subject, IReadOnlyList<string> SessionIds, string ActorSubject, string? ActorName) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "auth.session.revoked";

    IAuditActor? IAuditedCommand.AuditActor => new ChangeActor(ActorSubject, ActorName);

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>How many sign-ins were ended.</summary>
public sealed record PersonClientSessionsEnded(int Count);

/// <summary>
/// Names for group IDs an identity provider sends, such as Entra group object IDs, from that provider or from every one that can
/// look them up when Provider is null. Replies <see cref="ProviderGroupNames"/>.
/// </summary>
public sealed record DescribeProviderGroups(string? Provider, IReadOnlyList<string> Ids);

/// <summary>The names found, keyed by ID, and why any are missing (for example a permission to grant), or null.</summary>
public sealed record ProviderGroupNames(IReadOnlyDictionary<string, string> Names, string? Problem);

/// <summary>Searches identity-provider groups by the start of their name, for picking a group by name. Replies <see cref="ProviderGroupMatches"/>.</summary>
/// <param name="Text">Empty lists the first groups by name; null only checks whether groups can be looked up.</param>
/// <param name="Provider">The provider to search; null means every one that can look groups up.</param>
public sealed record SearchProviderGroups(string? Text, string? Provider = null);

/// <summary>Matching groups; Available is false when no provider can look groups up; Problem says why a search failed.</summary>
public sealed record ProviderGroupMatches(IReadOnlyList<ProviderGroupMatch> Groups, bool Available, string? Problem) {
    /// <summary>The most groups to show at once; a search can return one more, meaning there are others.</summary>
    public const int Most = 100;
}

/// <summary>One group: its ID as the provider sends it in sign-ins, and its name.</summary>
public sealed record ProviderGroupMatch(string Id, string Name);
