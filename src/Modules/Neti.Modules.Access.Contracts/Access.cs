using Neti.Abstractions.Security;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;

namespace Neti.Modules.Access.Contracts;

/// <summary>One identity-provider claim kept for a person, e.g. groups = an Entra group id.</summary>
public sealed record PersonClaim(string Type, string Value);

/// <summary>Someone signed in; remembers who they are and the claims access rules can match.</summary>
public sealed record RecordSignIn(string Subject, string? Name, string Provider, IReadOnlyList<PersonClaim> Claims);

/// <summary>A person, with the groups they are in now. LastSignInAt is null for someone imported who hasn't signed in; their claims are then the expected ones.</summary>
public sealed record PersonInfo(
    string Subject,
    string? Name,
    string Provider,
    IReadOnlyList<PersonClaim> Claims,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset? LastSignInAt,
    IReadOnlyList<Guid> GroupIds);

/// <summary>Anyone whose identity provider sends this claim with this value is a member.</summary>
public sealed record ClaimMatch(string Claim, string Value);

/// <summary>A named set of people: listed subjects, plus anyone matching one of the claims.</summary>
public sealed record AccessGroupInfo(
    Guid Id,
    string Name,
    string? Description,
    IReadOnlyList<string> Subjects,
    IReadOnlyList<ClaimMatch> Claims,
    DateTimeOffset UpdatedAt,
    string UpdatedBy);

/// <summary>A group in a create or update.</summary>
public sealed record AccessGroupSettings(string Name, string? Description, IReadOnlyList<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

/// <summary>Which tools of a server are offered.</summary>
public enum ToolMode {
    /// <summary>Every tool unless switched off; a new tool appears without review.</summary>
    AllowAll,

    /// <summary>Only tools switched on; a new tool stays hidden until an administrator switches it on.</summary>
    Allowlist,
}

/// <summary>Who may use a server and which of its tools are offered. Group ids apply only when the audience is Groups.</summary>
public sealed record ServerAccessInfo(Guid ServerId, IReadOnlyList<Guid> GroupIds, ToolMode Mode, ServerAudience Audience);

/// <summary>Who may use a server. A server nobody has chosen for yet is open to nobody.</summary>
public enum ServerAudience {
    /// <summary>Nobody, until an administrator chooses.</summary>
    Nobody,

    /// <summary>Everyone who can sign in.</summary>
    Everyone,

    /// <summary>Members of the chosen groups.</summary>
    Groups,
}

/// <summary>A tool a server has published, whether it is offered, and how an administrator changed what clients see.</summary>
public sealed record ToolInfo(
    string Name, string? Description, bool Offered, bool? Choice, DateTimeOffset FirstSeenAt, ToolOverride Override,
    string? ServerTitle = null, bool? ServerReadOnlyHint = null, bool? ServerDestructiveHint = null);

/// <summary>
/// What clients see of a tool instead of what its server publishes. Null keeps the server's own value. A retired tool is
/// hidden, and a call to it is answered with RetiredHint without reaching the server. OperationArgument isn't shown to
/// clients: for a general-purpose tool, it's the arguments that name the operation, separated by commas.
/// </summary>
public sealed record ToolOverride(
    string? Title = null,
    string? Description = null,
    bool? ReadOnlyHint = null,
    bool? DestructiveHint = null,
    bool Retired = false,
    string? RetiredHint = null,
    string? OperationArgument = null) {
    /// <summary>No changes.</summary>
    public static ToolOverride None { get; } = new();

    /// <summary>Whether anything is overridden.</summary>
    public bool IsSet => this != None;
}

/// <summary>Set what clients see of one tool.</summary>
public sealed record SetToolOverride(Guid ServerId, string ServerName, string Tool, ToolOverride Override, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.tool.override";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Who made a change, for the audit trail.</summary>
public sealed record AccessActor(string Subject, string? Name) : IAuditActor;

/// <summary>Add a group.</summary>
public sealed record CreateAccessGroup(AccessGroupSettings Settings, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.group.created";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Change a group.</summary>
public sealed record UpdateAccessGroup(Guid Id, AccessGroupSettings Settings, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.group.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Remove a group. Refused while a server is restricted to it alone.</summary>
public sealed record DeleteAccessGroup(Guid Id, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.group.deleted";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Set who may use a server: nobody, everyone who can sign in, or members of the given groups.</summary>
public sealed record SetServerGroups(Guid ServerId, string ServerName, ServerAudience Audience, IReadOnlyList<Guid> GroupIds, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.server.groups";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Set which tools of a server are offered. Choices map tool names to on or off; null clears a choice.</summary>
public sealed record SetServerTools(Guid ServerId, string ServerName, ToolMode Mode, IReadOnlyDictionary<string, bool?> Choices, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.server.tools";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>Outcome of an access command.</summary>
public sealed record AccessResult(bool Succeeded, string? Error) {
    /// <summary>A successful result.</summary>
    public static AccessResult Ok() => new(true, null);

    /// <summary>A refused command, with a message for people.</summary>
    public static AccessResult Fail(string error) => new(false, error);
}

/// <summary>Groups, server access or tool choices changed; every node reloads and clients are told their tools changed.</summary>
public sealed record AccessChanged : IBroadcastMessage;

/// <summary>A named set of permissions and the people who hold it: listed subjects or anyone matching a claim.</summary>
public sealed record RoleInfo(
    Guid Id,
    string Name,
    string? Description,
    IReadOnlyList<string> Permissions,
    IReadOnlyList<string> Subjects,
    IReadOnlyList<ClaimMatch> Claims,
    DateTimeOffset UpdatedAt,
    string UpdatedBy);

/// <summary>A role in a create or update.</summary>
public sealed record RoleSettings(string Name, string? Description, IReadOnlyList<string> Permissions, IReadOnlyList<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

/// <summary>Add a role.</summary>
public sealed record CreateRole(RoleSettings Settings, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.role.created";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.RolesManage;
}

/// <summary>Change a role; holders gain or lose its permissions within seconds.</summary>
public sealed record UpdateRole(Guid Id, RoleSettings Settings, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.role.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.RolesManage;
}

/// <summary>Remove a role.</summary>
public sealed record DeleteRole(Guid Id, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.role.deleted";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.RolesManage;
}

/// <summary>
/// What a person may do in Neti's own admin interface and tools. An owner is named an administrator in configuration:
/// they hold every permission and can't be locked out.
/// </summary>
public sealed record PersonPermissions(bool Owner, IReadOnlySet<string> Permissions, IReadOnlyList<string> Roles) {
    /// <summary>Whether the person holds the permission.</summary>
    public bool Has(string permission) => Owner || Permissions.Contains(permission);

    /// <summary>Whether the person may use the admin interface at all.</summary>
    public bool Any => Owner || Permissions.Any(p => p != NetiPermissions.ApprovalsConfirmOwn);
}

/// <summary>The owner rules from configuration.</summary>
public sealed record OwnerRules(IReadOnlyList<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

/// <summary>Claim ownership of a Neti that has none, proving the right to with the setup code from its log.</summary>
public sealed record ClaimOwnership(string Subject, string? Name, string Code) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.owner.claimed";

    IAuditActor? IAuditedCommand.AuditActor => new ChangeActor(Subject, Name);

    string? IAuditedCommand.RequiredPermission => null;
}

/// <summary>What a setup code check found.</summary>
public enum SetupCodeCheck {
    /// <summary>The code is right and still valid.</summary>
    Valid,

    /// <summary>Wrong code; more attempts remain.</summary>
    Wrong,

    /// <summary>No code is waiting: it expired or was used. Restarting Neti issues a new one.</summary>
    Unavailable,

    /// <summary>Too many wrong codes were tried recently; the code works again after a pause.</summary>
    Locked,

    /// <summary>Neti already has an owner; setup is over.</summary>
    Owned,
}

/// <summary>The first-time setup checklist an owner works through.</summary>
public enum SetupStep {
    /// <summary>Who may sign in at the identity provider.</summary>
    SignIn,

    /// <summary>The first MCP server.</summary>
    FirstServer,

    /// <summary>The prompt security mode to start in.</summary>
    PromptSecurity,
}

/// <summary>Where first-time setup stands. Acknowledged steps were confirmed by an owner; Dismissed hides the checklist.</summary>
public sealed record SetupProgress(IReadOnlySet<SetupStep> Acknowledged, bool Dismissed);

/// <summary>Mark a checklist step as handled.</summary>
public sealed record AcknowledgeSetupStep(SetupStep Step, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.setup.step";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => null;
}

/// <summary>Hide the setup checklist for good.</summary>
public sealed record DismissSetup(AccessActor Actor);

/// <summary>Make a person an owner. Only owners may.</summary>
public sealed record AddOwner(string Subject, string? Name, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.owner.added";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.Owner;
}

/// <summary>Remove an owner added in the admin interface. Refused for the last owner and for owners named in configuration.</summary>
public sealed record RemoveOwner(string Subject, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.owner.removed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.Owner;
}

/// <summary>An owner added in the admin interface or during setup.</summary>
public sealed record OwnerInfo(string Subject, string? Name, DateTimeOffset Since);

/// <summary>
/// Offboarding: signs a person out everywhere, disconnects their backend accounts and ends what they could still run through
/// approvals. Every part runs even if another fails; <c>Parts</c> limits a retry to the ones that failed.
/// Replies <see cref="PersonAccessRevoked"/>.
/// </summary>
public sealed record RevokePersonAccess(string Subject, AccessActor Actor, IReadOnlyList<string>? Parts = null) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.person_revoked";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>The outcome of each part of revoking a person's access.</summary>
public sealed record PersonAccessRevoked(IReadOnlyList<PersonAccessPart> Parts) {
    /// <summary>Whether every part succeeded.</summary>
    public bool Succeeded => Parts.All(p => p.Succeeded);
}

/// <summary>One part: <c>sessions</c>, <c>connections</c> or <c>approvals</c>, what it did, and anything left to do by hand.</summary>
public sealed record PersonAccessPart(string Part, bool Succeeded, string Summary, IReadOnlyList<string> FollowUp);
