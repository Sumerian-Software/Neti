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
