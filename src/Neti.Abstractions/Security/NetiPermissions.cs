namespace Neti.Abstractions.Security;

/// <summary>One thing a role can allow.</summary>
public sealed record PermissionInfo(string Name, string Category, string Label, string Description);

/// <summary>
/// Every permission, by category. Each admin page action, admin endpoint and Neti MCP tool requires one. Owners, the
/// administrators named in configuration, hold all of them.
/// </summary>
public static class NetiPermissions {
    public const string AuditRead = "audit.read";
    public const string AuditDownload = "audit.download";
    public const string AuditDestinationsManage = "audit.destinations.manage";
    public const string SecurityRead = "security.read";
    public const string SecurityDetectionsRead = "security.detections.read";
    public const string SecurityDetectionsTriage = "security.detections.triage";
    public const string SecuritySettingsManage = "security.settings.manage";
    public const string ServersRead = "servers.read";
    public const string ServersManage = "servers.manage";
    public const string ServersReconnect = "servers.reconnect";
    public const string AccessRead = "access.read";
    public const string AccessManage = "access.manage";
    public const string SignInManage = "signin.manage";

    /// <summary>Not a permission a role can hold: the action is reserved for owners.</summary>
    public const string Owner = "owner";
    public const string RolesRead = "roles.read";
    public const string RolesManage = "roles.manage";
    public const string ApprovalsRead = "approvals.read";
    public const string ApprovalsDecide = "approvals.decide";
    public const string ApprovalsArguments = "approvals.arguments";
    public const string ApprovalsManage = "approvals.manage";
    public const string ApprovalsConfirmOwn = "approvals.confirm.own";

    /// <summary>The catalog, in display order.</summary>
    /// <summary>How the Roles page names a permission, such as "Approvals: Approve or deny".</summary>
    public static string Display(string permission) =>
        All.FirstOrDefault(p => p.Name == permission) is { } info ? $"{info.Category}: {info.Label}" : permission;

    public static IReadOnlyList<PermissionInfo> All { get; } = [
        new(AuditRead, "Audit", "Read the audit log", "Search the audit log and see destination status."),
        new(AuditDownload, "Audit", "Download audit events", "Download audit events as CSV or JSON Lines."),
        new(AuditDestinationsManage, "Audit", "Manage destinations", "Add, change, test and delete audit destinations."),
        new(SecurityRead, "Prompt security", "See prompt security", "See totals, modes, rules and scanner health."),
        new(SecurityDetectionsRead, "Prompt security", "Read detection excerpts", "Open detections and read their excerpts, which can contain client data."),
        new(SecurityDetectionsTriage, "Prompt security", "Triage detections", "Mark detections reviewed or false positive, or reopen them."),
        new(SecuritySettingsManage, "Prompt security", "Change prompt security", "Change modes, rules, custom rules, exceptions and the fail mode."),
        new(ServersRead, "MCP servers", "See servers", "See servers, their health and their tools."),
        new(ServersManage, "MCP servers", "Manage servers", "Add, change, enable, disable and delete servers."),
        new(ServersReconnect, "MCP servers", "Reconnect servers", "Reconnect a server on every node."),
        new(AccessRead, "Access", "See access", "See people, access groups and who can use each server."),
        new(AccessManage, "Access", "Manage access", "Change access groups, server access, tool choices and tool overrides."),
        new(SignInManage, "Sign-in", "See sign-in settings", "See the identity providers and who may sign in with them. Only owners can change them, since a provider decides who people are."),
        new(RolesRead, "Roles", "See roles", "See roles, who holds them and who the owners are."),
        new(RolesManage, "Roles", "Manage roles", "Create and change roles and who holds them. Anyone with this can grant themselves anything."),
        new(ApprovalsRead, "Approvals", "See approvals", "See approval requests, decisions, the approval policy and notification channels."),
        new(ApprovalsDecide, "Approvals", "Approve or deny", "Approve or deny other people's high-impact tool calls, seeing their arguments, and always allow a tool for one person."),
        new(ApprovalsArguments, "Approvals", "See call arguments", "See the arguments of held calls without deciding them. They can name customers, accounts and data."),
        new(ApprovalsManage, "Approvals", "Manage approvals", "Change the approval policy, per-tool rules and where approvers are notified, and always allow a tool for everyone."),
        new(ApprovalsConfirmOwn, "Approvals", "Confirm own high-risk calls", "Confirm their own high-risk tool calls instead of waiting for a second person, except for tools that always need one. Doesn't open the admin interface."),
    ];

    /// <summary>Policy name requiring one permission.</summary>
    public static string Policy(string permission) => "neti.permission:" + permission;
}
