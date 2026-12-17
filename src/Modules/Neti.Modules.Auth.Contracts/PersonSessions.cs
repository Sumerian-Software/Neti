using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Auth.Contracts;

/// <summary>Signs a person out of every MCP client by revoking all their tokens. Replies <see cref="PersonSessionsRevoked"/>.</summary>
public sealed record RevokePersonSessions(string Subject, string ActorSubject, string? ActorName) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "auth.sessions.revoked";

    IAuditActor? IAuditedCommand.AuditActor => new ChangeActor(ActorSubject, ActorName);

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>How many of the person's sessions were revoked.</summary>
public sealed record PersonSessionsRevoked(int Count);
