using Neti.Abstractions.Messaging;

namespace Neti.Modules.Access.Contracts;

/// <summary>One identity-provider claim kept for a person, e.g. groups = an Entra group id.</summary>
public sealed record PersonClaim(string Type, string Value);

/// <summary>Someone signed in; remembers who they are and the claims access rules can match.</summary>
public sealed record RecordSignIn(string Subject, string? Name, string Provider, IReadOnlyList<PersonClaim> Claims);

/// <summary>A person who has signed in, with the groups they are in now.</summary>
public sealed record PersonInfo(
    string Subject,
    string? Name,
    string Provider,
    IReadOnlyList<PersonClaim> Claims,
    DateTimeOffset FirstSeenAt,
    DateTimeOffset LastSignInAt,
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

/// <summary>Who may use a server and which of its tools are offered. No groups means everyone who can sign in.</summary>
public sealed record ServerAccessInfo(Guid ServerId, IReadOnlyList<Guid> GroupIds, ToolMode Mode);

/// <summary>A tool a server has published, whether it is offered, and how an administrator changed what clients see.</summary>
public sealed record ToolInfo(string Name, string? Description, bool Offered, bool? Choice, DateTimeOffset FirstSeenAt, ToolOverride Override);

/// <summary>
/// What clients see of a tool instead of what its server publishes. Null keeps the server's own value. A retired tool is
/// hidden, and a call to it is answered with RetiredHint without reaching the server.
/// </summary>
public sealed record ToolOverride(
    string? Title = null,
    string? Description = null,
    bool? ReadOnlyHint = null,
    bool? DestructiveHint = null,
    bool Retired = false,
    string? RetiredHint = null) {
    /// <summary>No changes.</summary>
    public static ToolOverride None { get; } = new();

    /// <summary>Whether anything is overridden.</summary>
    public bool IsSet => this != None;
}

/// <summary>Set what clients see of one tool.</summary>
public sealed record SetToolOverride(Guid ServerId, string ServerName, string Tool, ToolOverride Override, AccessActor Actor);

/// <summary>Who made a change, for the audit trail.</summary>
public sealed record AccessActor(string Subject, string? Name);

/// <summary>Add a group.</summary>
public sealed record CreateAccessGroup(AccessGroupSettings Settings, AccessActor Actor);

/// <summary>Change a group.</summary>
public sealed record UpdateAccessGroup(Guid Id, AccessGroupSettings Settings, AccessActor Actor);

/// <summary>Remove a group. Refused while a server is restricted to it alone.</summary>
public sealed record DeleteAccessGroup(Guid Id, AccessActor Actor);

/// <summary>Set who may use a server; empty group ids open it to everyone.</summary>
public sealed record SetServerGroups(Guid ServerId, string ServerName, IReadOnlyList<Guid> GroupIds, AccessActor Actor);

/// <summary>Set which tools of a server are offered. Choices map tool names to on or off; null clears a choice.</summary>
public sealed record SetServerTools(Guid ServerId, string ServerName, ToolMode Mode, IReadOnlyDictionary<string, bool?> Choices, AccessActor Actor);

/// <summary>Outcome of an access command.</summary>
public sealed record AccessResult(bool Succeeded, string? Error) {
    /// <summary>A successful result.</summary>
    public static AccessResult Ok() => new(true, null);

    /// <summary>A refused command, with a message for people.</summary>
    public static AccessResult Fail(string error) => new(false, error);
}

/// <summary>Groups, server access or tool choices changed; every node reloads and clients are told their tools changed.</summary>
public sealed record AccessChanged : IBroadcastMessage;

/// <summary>Reads people, groups and server access for the admin UI.</summary>
public interface IAccessDirectory {
    /// <summary>Every group, by name.</summary>
    ValueTask<IReadOnlyList<AccessGroupInfo>> ListGroupsAsync(CancellationToken cancellationToken);

    /// <summary>Everyone who has signed in, most recent first.</summary>
    ValueTask<IReadOnlyList<PersonInfo>> ListPeopleAsync(CancellationToken cancellationToken);

    /// <summary>Access settings of every server that has any.</summary>
    ValueTask<IReadOnlyList<ServerAccessInfo>> ListServersAsync(CancellationToken cancellationToken);

    /// <summary>The tools a server has published, with whether each is offered.</summary>
    ValueTask<IReadOnlyList<ToolInfo>> ListToolsAsync(Guid serverId, CancellationToken cancellationToken);
}

/// <summary>What the gateway asks before it lists or runs a tool.</summary>
public interface IAccessPolicy {
    /// <summary>Whether this person may use the server at all.</summary>
    ValueTask<bool> CanUseServerAsync(string? subject, Guid serverId, CancellationToken cancellationToken);

    /// <summary>Whether the server's tool is offered. Unknown tools follow the server's mode.</summary>
    ValueTask<bool> IsOfferedAsync(Guid serverId, string tool, CancellationToken cancellationToken);

    /// <summary>How an administrator changed the tool, or <see cref="ToolOverride.None"/>.</summary>
    ValueTask<ToolOverride> OverrideAsync(Guid serverId, string tool, CancellationToken cancellationToken);

    /// <summary>Records the tools a server publishes, so administrators can choose among them. Cheap when nothing is new.</summary>
    ValueTask RecordToolsAsync(Guid serverId, IReadOnlyList<(string Name, string? Description)> tools, CancellationToken cancellationToken);
}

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
public sealed record CreateRole(RoleSettings Settings, AccessActor Actor);

/// <summary>Change a role; holders gain or lose its permissions within seconds.</summary>
public sealed record UpdateRole(Guid Id, RoleSettings Settings, AccessActor Actor);

/// <summary>Remove a role.</summary>
public sealed record DeleteRole(Guid Id, AccessActor Actor);

/// <summary>
/// What a person may do in Neti's own admin interface and tools. An owner is named an administrator in configuration:
/// they hold every permission and can't be locked out.
/// </summary>
public sealed record PersonPermissions(bool Owner, IReadOnlySet<string> Permissions, IReadOnlyList<string> Roles) {
    /// <summary>Whether the person holds the permission.</summary>
    public bool Has(string permission) => Owner || Permissions.Contains(permission);

    /// <summary>Whether the person may use the admin interface at all.</summary>
    public bool Any => Owner || Permissions.Count > 0;
}

/// <summary>Resolves permissions from roles and the configured owners, live, so a change applies to open sessions.</summary>
public interface IPermissions {
    /// <summary>The person's permissions now.</summary>
    ValueTask<PersonPermissions> ForAsync(string subject, CancellationToken cancellationToken);

    /// <summary>Every role, by name.</summary>
    ValueTask<IReadOnlyList<RoleInfo>> ListRolesAsync(CancellationToken cancellationToken);

    /// <summary>Who owns Neti, as configuration names them: listed subjects and claim rules.</summary>
    OwnerRules Owners { get; }
}

/// <summary>The owner rules from configuration.</summary>
public sealed record OwnerRules(IReadOnlyList<string> Subjects, IReadOnlyList<ClaimMatch> Claims);

/// <summary>Claim ownership of a Neti that has none, proving the right to with the setup code from its log.</summary>
public sealed record ClaimOwnership(string Subject, string? Name, string Code);

/// <summary>What a setup code check found.</summary>
public enum SetupCodeCheck {
    /// <summary>The code is right and still valid.</summary>
    Valid,

    /// <summary>Wrong code; more attempts remain.</summary>
    Wrong,

    /// <summary>No code is waiting: it expired, was used up, or too many wrong attempts were made. Restarting Neti issues a new one.</summary>
    Unavailable,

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
public sealed record AcknowledgeSetupStep(SetupStep Step, AccessActor Actor);

/// <summary>Hide the setup checklist for good.</summary>
public sealed record DismissSetup(AccessActor Actor);

/// <summary>Ownership and first-time setup.</summary>
public interface IOwnership {
    /// <summary>Whether Neti has an owner, named in configuration or claimed with a setup code.</summary>
    ValueTask<bool> HasOwnerAsync(CancellationToken cancellationToken);

    /// <summary>Checks a setup code without using it up. Wrong codes count towards the attempt limit.</summary>
    ValueTask<(SetupCodeCheck Result, int AttemptsLeft)> CheckSetupCodeAsync(string code, CancellationToken cancellationToken);

    /// <summary>Owners added in the admin interface or during setup; configured owners come from <see cref="IPermissions.Owners"/>.</summary>
    ValueTask<IReadOnlyList<OwnerInfo>> ListOwnersAsync(CancellationToken cancellationToken);

    /// <summary>The setup checklist's state.</summary>
    ValueTask<SetupProgress> GetProgressAsync(CancellationToken cancellationToken);
}

/// <summary>Make a person an owner. Only owners may.</summary>
public sealed record AddOwner(string Subject, string? Name, AccessActor Actor);

/// <summary>Remove an owner added in the admin interface. Refused for the last owner and for owners named in configuration.</summary>
public sealed record RemoveOwner(string Subject, AccessActor Actor);

/// <summary>An owner added in the admin interface or during setup.</summary>
public sealed record OwnerInfo(string Subject, string? Name, DateTimeOffset Since);
