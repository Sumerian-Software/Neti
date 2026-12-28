namespace Neti.Modules.Access.Contracts;

/// <summary>Every access group. Replies <see cref="AccessGroups"/>.</summary>
public sealed record ListAccessGroups;

/// <summary>The access groups.</summary>
public sealed record AccessGroups(IReadOnlyList<AccessGroupInfo> Items);

/// <summary>Everyone who has signed in or been imported. Replies <see cref="People"/>.</summary>
public sealed record ListPeople;

/// <summary>People who have signed in or been imported.</summary>
public sealed record People(IReadOnlyList<PersonInfo> Items);

/// <summary>Each server's access settings. Replies <see cref="ServerAccessList"/>.</summary>
public sealed record ListServerAccess;

/// <summary>Servers' access settings.</summary>
public sealed record ServerAccessList(IReadOnlyList<ServerAccessInfo> Items);

/// <summary>Which of these servers a person may use. Replies <see cref="UsableServers"/>.</summary>
public sealed record GetUsableServers(string Subject, IReadOnlyList<Guid> ServerIds);

/// <summary>The servers the person may use.</summary>
public sealed record UsableServers(IReadOnlyList<Guid> ServerIds);

/// <summary>The tools Neti has seen on a server. Replies <see cref="ServerTools"/>.</summary>
public sealed record ListServerTools(Guid ServerId);

/// <summary>A server's tools.</summary>
public sealed record ServerTools(IReadOnlyList<ToolInfo> Items);

/// <summary>What a person may do in Neti. Replies <see cref="PersonPermissions"/>.</summary>
public sealed record GetPermissions(string Subject);

/// <summary>Every role. Replies <see cref="Roles"/>.</summary>
public sealed record ListRoles;

/// <summary>The roles.</summary>
public sealed record Roles(IReadOnlyList<RoleInfo> Items);

/// <summary>Who counts as an owner. Replies <see cref="OwnerRules"/>.</summary>
public sealed record GetOwnerRules;

/// <summary>Whether Neti has an owner yet. Replies <see cref="OwnershipState"/>.</summary>
public sealed record GetOwnershipState;

/// <summary>Whether Neti has an owner yet.</summary>
public sealed record OwnershipState(bool HasOwner);

/// <summary>Owners added in the admin interface or during setup. Replies <see cref="Owners"/>.</summary>
public sealed record ListOwners;

/// <summary>Owners added in the admin interface or during setup.</summary>
public sealed record Owners(IReadOnlyList<OwnerInfo> Items);

/// <summary>Checks a setup code without using it up. Replies <see cref="SetupCodeResult"/>.</summary>
public sealed record CheckSetupCode(string Code);

/// <summary>Whether a setup code is valid, and how many attempts remain.</summary>
public sealed record SetupCodeResult(SetupCodeCheck Result, int AttemptsLeft);

/// <summary>The setup checklist's state. Replies <see cref="SetupProgress"/>.</summary>
public sealed record GetSetupProgress;

/// <summary>The rules the gateway applies on every call, for its local copy. Replies <see cref="GatewayAccessRules"/>.</summary>
public sealed record GetGatewayAccessRules;

/// <summary>
/// The access rules the gateway needs to decide calls on its own: which groups each limited server needs, which groups
/// each person is in, and each tool's choice and override.
/// </summary>
public sealed record GatewayAccessRules(
    IReadOnlyList<ServerGroupRule> Servers, IReadOnlyList<MemberGroups> Members, IReadOnlyList<Guid> AllowlistServers, IReadOnlyList<ToolRule> Tools);

/// <summary>Who may use a server; a server missing from the rules is open to nobody.</summary>
public sealed record ServerGroupRule(Guid ServerId, ServerAudience Audience, IReadOnlyList<Guid> GroupIds);

/// <summary>The groups a person is in.</summary>
public sealed record MemberGroups(string Subject, IReadOnlyList<Guid> GroupIds);

/// <summary>A tool's on/off choice and its override.</summary>
public sealed record ToolRule(Guid ServerId, string Tool, bool? Choice, ToolOverride? Override);

/// <summary>Published by the gateway when a server lists tools Neti hasn't recorded, or whose description, title or hints changed.</summary>
public sealed record ServerToolsSeen(Guid ServerId, IReadOnlyList<SeenTool> Tools);

/// <summary>A tool a server listed, with the title and hints the server publishes for it.</summary>
public sealed record SeenTool(string Name, string? Description, string? Title = null, bool? ReadOnlyHint = null, bool? DestructiveHint = null);

/// <summary>
/// Published on each node once its Access module has dropped access rules a change made stale, so a copy fetched from
/// now on is current. The gateway refreshes its copy on this, not on <see cref="AccessChanged"/>, which could arrive first.
/// </summary>
public sealed record AccessRulesRefreshed;
