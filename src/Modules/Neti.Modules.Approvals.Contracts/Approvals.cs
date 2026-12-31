using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;
using Neti.Abstractions.Security;

namespace Neti.Modules.Approvals.Contracts;

/// <summary>How high-impact tool calls are handled.</summary>
public enum ApprovalMode {
    /// <summary>Calls aren't assessed.</summary>
    Off,

    /// <summary>Calls are assessed and what would have needed approval is recorded, but nothing is held.</summary>
    Monitor,

    /// <summary>Calls that need approval are held until confirmed or approved.</summary>
    Enforce,
}

/// <summary>How much harm a call could do.</summary>
public enum RiskLevel {
    /// <summary>Nothing suggests impact.</summary>
    None,

    /// <summary>Some impact, contained.</summary>
    Medium,

    /// <summary>Wide or hard-to-undo impact, such as mass changes or scripts across many targets.</summary>
    High,
}

/// <summary>How risk levels are named to people.</summary>
public static class RiskLevels {
    /// <summary>The name shown in the admin UI, pages and notices.</summary>
    public static string Label(this RiskLevel risk) => risk == RiskLevel.None ? "Low" : risk.ToString();
}

/// <summary>Who must agree before a call runs.</summary>
public enum ApprovalTier {
    /// <summary>Nobody: the call runs.</summary>
    None,

    /// <summary>The person making the call confirms it, with a button in their AI client.</summary>
    Requester,

    /// <summary>Someone else with the approvals permission approves it in Neti.</summary>
    SecondPerson,
}

/// <summary>Where an approval request stands.</summary>
public enum ApprovalState {
    /// <summary>Waiting for the requester or an approver.</summary>
    Pending,

    /// <summary>Approved; the call can run once with exactly these arguments.</summary>
    Approved,

    /// <summary>Approved and used: the call ran.</summary>
    Used,

    /// <summary>Refused by an approver.</summary>
    Denied,

    /// <summary>Nobody decided in time, or an approval wasn't used in time.</summary>
    Expired,

    /// <summary>Recorded in Monitor mode only: this call would have needed approval.</summary>
    Monitored,

    /// <summary>Approved, then taken back by an approver before it ran.</summary>
    Revoked,

    /// <summary>Withdrawn by the requester before anyone decided.</summary>
    Withdrawn,
}

/// <summary>
/// What an MCP server said about a tool: its annotations, a risk level in its metadata if it sent one, which argument
/// names the client tenant the call acts on, if it said, and for a general-purpose tool the arguments that name the
/// operation, separated by commas.
/// </summary>
public sealed record ToolRiskHints(
    bool? ReadOnly, bool? Destructive, bool? OpenWorld, string? DeclaredRisk, string? ClientArgument = null, string? OperationArgument = null);

/// <summary>How a tool and the operation it runs are named to people, and how standing approvals tell operations apart.</summary>
public static class ToolLabels {
    /// <summary>The tool, with its operation when that's known.</summary>
    public static string Label(string tool, string? operation) => string.IsNullOrEmpty(operation) ? tool : $"{tool} → {operation}";
}

/// <summary>
/// The gateway asks before running a tool call. Neti assesses it, and either lets it run, finds an approval already
/// granted for exactly this call, or opens an approval request. GroupIds are the access groups the person is in now. Replies <see cref="ToolCallCheck"/>.
/// </summary>
public sealed record CheckToolCall(
    Guid ServerId, string Server, string Tool, string? Subject, string? PersonName, string? ClientName, ToolRiskHints Hints, string ArgumentsJson,
    bool CanAskReason = false, IReadOnlyList<Guid>? GroupIds = null);

/// <summary>What the gateway should do with a call.</summary>
public enum ToolCallVerdict {
    /// <summary>Run it.</summary>
    Run,

    /// <summary>Ask the requester to confirm it.</summary>
    Confirm,

    /// <summary>Wait for someone else to approve it.</summary>
    AwaitApproval,

    /// <summary>Refuse it: it was denied.</summary>
    Refuse,
}

/// <summary>
/// The gateway's answer for a call, with the request it opened or used. <c>Link</c> is where the requester confirms, or
/// where an approver reviews; <c>HoldSeconds</c> is how long the gateway waits for an approver before answering;
/// <c>Operation</c> is what a general-purpose tool runs, when that's known.
/// </summary>
public sealed record ToolCallCheck(
    ToolCallVerdict Verdict, Guid? ApprovalId, RiskLevel Risk, IReadOnlyList<string> Reasons, string? Link, DateTimeOffset? ExpiresAt, int HoldSeconds = 0,
    int NotifiedChannels = 0, string? StatusLink = null, bool AskReason = false, string? Operation = null);

/// <summary>The requester confirms their own call, from their AI client or the confirm page. Replies <see cref="ApprovalResult"/>.</summary>
public sealed record ConfirmApproval(Guid Id, string Subject, bool Confirm);

/// <summary>
/// The requester's own words on why they need a held call, asked once when it's created; approvers are notified after it.
/// Replies <see cref="ApprovalResult"/>.
/// </summary>
public sealed record SubmitApprovalReason(Guid Id, string Subject, string? Reason);

/// <summary>The requester withdraws their own request while it waits for an approver. Replies <see cref="ApprovalResult"/>.</summary>
public sealed record WithdrawApproval(Guid Id, string Subject);

/// <summary>An approver takes back an approval that hasn't been used, so the call can no longer run.</summary>
public sealed record RevokeApproval(Guid Id, string? Comment, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.revoked";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsDecide;
}

/// <summary>Uses an approval for the call it was granted for, once. Replies <see cref="ApprovalResult"/>.</summary>
public sealed record UseApproval(Guid Id);

/// <summary>
/// Makes a used approval usable again, because the server asked the person a question instead of finishing the call.
/// Replies <see cref="ApprovalResult"/>.
/// </summary>
public sealed record ReturnApproval(Guid Id);

/// <summary>Outcome of an approval action, with a message for people when refused.</summary>
public sealed record ApprovalResult(bool Succeeded, string? Error) {
    /// <summary>Success.</summary>
    public static ApprovalResult Ok() => new(true, null);

    /// <summary>Refusal with a reason.</summary>
    public static ApprovalResult Fail(string error) => new(false, error);
}

/// <summary>Who decided.</summary>
public sealed record ApprovalActor(string Subject, string? Name) : IAuditActor;

/// <summary>An approver approves or denies a request. Nobody can decide their own request, and a denial needs a reason for the requester.</summary>
public sealed record DecideApproval(
    Guid Id, bool Approve, string? Comment, ApprovalActor Actor, ApprovalScope Scope = ApprovalScope.Once, int? StandingDays = null,
    Guid? GroupId = null) : IAuditedCommand {
    string IAuditedCommand.AuditAction => Approve ? "approval.approved" : "approval.denied";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission =>
        Approve && Scope is ApprovalScope.AlwaysForEveryone or ApprovalScope.AlwaysForGroup ? NetiPermissions.ApprovalsManage : NetiPermissions.ApprovalsDecide;
}

/// <summary>How far an approval reaches.</summary>
public enum ApprovalScope {
    /// <summary>This call, with exactly these arguments, once.</summary>
    Once,

    /// <summary>Every call of this tool, or of this operation when it's known, by this person, whatever the arguments, until revoked.</summary>
    AlwaysForPerson,

    /// <summary>Every call of this tool, or of this operation when it's known, by anyone, whatever the arguments, until revoked.</summary>
    AlwaysForEveryone,

    /// <summary>Every call of this tool, or of this operation when it's known, by whoever is in an access group at the time, until revoked.</summary>
    AlwaysForGroup,
}

/// <summary>
/// A standing approval: a tool on a server that runs without asking, for one person, an access group or everyone. <c>Tool</c>
/// is a <see cref="ToolLabels.Label"/> when it covers one operation only. For a group, <c>PersonName</c> is the name it had when granted.
/// </summary>
public sealed record StandingApprovalInfo(
    Guid Id, Guid ServerId, string Server, string Tool, string? Subject, string? PersonName, string GrantedBy, string? GrantedByName,
    DateTimeOffset GrantedAt, Guid? FromRequest, string? Comment, DateTimeOffset? LastUsedAt, int Uses, DateTimeOffset? ExpiresAt = null,
    Guid? GroupId = null) {
    /// <summary>Whether it covers more than one person, which takes a higher permission to grant and revoke.</summary>
    public bool Shared => GroupId is not null || Subject is null;
}

/// <summary>Every standing approval in force. Replies <see cref="StandingApprovals"/>.</summary>
public sealed record ListStandingApprovals;

/// <summary>The standing approvals in force, newest first.</summary>
public sealed record StandingApprovals(IReadOnlyList<StandingApprovalInfo> Items);

/// <summary>The approver who just denied a request takes it back within a short window; it waits for a decision again.</summary>
public sealed record ReopenApproval(Guid Id, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.reopened";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsDecide;
}

/// <summary>Ends a standing approval. Revoking one for a group or everyone (<c>Shared</c>) needs the same permission as granting it.</summary>
public sealed record RevokeStandingApproval(Guid Id, bool Shared, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.standing.revoked";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => Shared ? NetiPermissions.ApprovalsManage : NetiPermissions.ApprovalsDecide;
}

/// <summary>
/// Offboarding: ends a person's open requests and unused approvals, revokes the standing approvals granted to them alone, and
/// takes them out of the rules that never ask.
/// Replies <see cref="PersonApprovalsRevoked"/>.
/// </summary>
public sealed record RevokePersonApprovals(string Subject, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.person_revoked";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}

/// <summary>How many requests and standing approvals were ended, and how many rules named them.</summary>
public sealed record PersonApprovalsRevoked(int Requests, int Standing, int Rules = 0);

/// <summary>What a person could still run through approvals. Replies <see cref="PersonApprovalCounts"/>.</summary>
public sealed record CountPersonApprovals(string Subject);

/// <summary>Requests waiting, approvals not yet used, standing approvals granted to the person alone, and rules naming them that never ask.</summary>
public sealed record PersonApprovalCounts(int Waiting, int Unused, int Standing, int Rules = 0);

/// <summary>A request was decided, confirmed, cancelled or expired; every node wakes calls waiting on it.</summary>
public sealed record ApprovalDecided(Guid Id, ApprovalState State) : IBroadcastMessage;

/// <summary>A request was created, used, or given a reason; open admin pages refresh what they show.</summary>
public sealed record ApprovalChanged(Guid Id) : IBroadcastMessage;

/// <summary>A request needs a second person; the Approvals module notifies approvers.</summary>
public sealed record ApprovalRequested(Guid Id);

/// <summary>
/// An approval request as people see it. <c>Operation</c> is what a general-purpose tool runs: null when the tool isn't
/// one, empty when Neti couldn't tell.
/// </summary>
public sealed record ApprovalInfo(
    Guid Id, DateTimeOffset RequestedAt, string? Subject, string? PersonName, string? ClientName, Guid ServerId, string Server, string Tool,
    string ArgumentsJson, RiskLevel Risk, ApprovalTier Tier, IReadOnlyList<string> Reasons, ApprovalState State, DateTimeOffset ExpiresAt,
    string? DecidedBy, string? DecidedByName, DateTimeOffset? DecidedAt, string? Comment, string? Client = null,
    string? RevokedByName = null, DateTimeOffset? RevokedAt = null, string? RevokeComment = null, string? RequesterReason = null, Guid? StandingId = null,
    string? Operation = null) {
    /// <summary>The server and tool, with the operation when that's known.</summary>
    public string QualifiedTool => $"{Server}__{ToolLabels.Label(Tool, Operation)}";

    /// <summary>Whether a rule held it for a second person, which a standing approval can't replace.</summary>
    public bool SecondPersonRule => SecondPersonReasons.Any(Reasons);
}

/// <summary>The reasons a request carries when a rule always needs a second person for it.</summary>
public static class SecondPersonReasons {
    /// <summary>The rule covers every call to the tool.</summary>
    public const string Tool = "an administrator requires a second person for this tool";

    /// <summary>The rule has conditions the call matches.</summary>
    public const string Calls = "an administrator's rule requires a second person for calls like this";

    /// <summary>Whether one of them is there.</summary>
    public static bool Any(IReadOnlyList<string> reasons) => reasons.Contains(Tool) || reasons.Contains(Calls);
}

/// <summary>A page of requests, newest first. Replies <see cref="ApprovalPage"/>.</summary>
public sealed record ListApprovals(
    IReadOnlyList<ApprovalState>? States = null, int Skip = 0, int Take = 50, string? Search = null, DateTimeOffset? Since = null, bool StandingOnly = false);

/// <summary>A page of requests and how many match.</summary>
public sealed record ApprovalPage(IReadOnlyList<ApprovalInfo> Items, int Total);

/// <summary>
/// How many requests are waiting and still valid, leaving out the viewer's own requests from those waiting for an
/// approver, and whether approvers are being notified. Replies <see cref="PendingApprovalCounts"/>.
/// </summary>
public sealed record CountPendingApprovals(string? Viewer = null);

/// <summary>
/// Requests the viewer could decide, the viewer's own requests waiting for someone else, requests waiting for their
/// requester, and the notification channels: how many deliver, and the names of those failing. FailingDetectionChannels
/// are failing channels that are told only about detections.
/// </summary>
public sealed record PendingApprovalCounts(
    int AwaitingApprover, int AwaitingRequester, int Yours = 0, int DeliveringChannels = 0, IReadOnlyList<string>? FailingChannels = null,
    IReadOnlyList<string>? FailingDetectionChannels = null);

/// <summary>One request. Replies <see cref="ApprovalDetail"/>.</summary>
public sealed record GetApproval(Guid Id);

/// <summary>One request, or null when there is none.</summary>
public sealed record ApprovalDetail(ApprovalInfo? Approval);

/// <summary>A rule for one tool, overriding the assessment.</summary>
public enum ToolApprovalRule {
    /// <summary>Follow the assessment.</summary>
    Assess,

    /// <summary>Never ask.</summary>
    Never,

    /// <summary>Always ask the requester to confirm.</summary>
    AlwaysConfirm,

    /// <summary>Always need a second person.</summary>
    AlwaysApprove,
}

/// <summary>A per-tool rule.</summary>
public sealed record ToolRuleInfo(
    Guid ServerId, string Server, string Tool, ToolApprovalRule Rule, DateTimeOffset? UpdatedAt = null, string? UpdatedBy = null);

/// <summary>
/// The approval policy. <c>ValidHours</c> is how long a request waits for a decision; <c>UseHours</c> is how long an
/// approval, once granted, can be used.
/// </summary>
public sealed record ApprovalSettings(
    ApprovalMode Mode, ApprovalTier MediumTier, ApprovalTier HighTier, int BulkMedium, int BulkHigh, int HoldSeconds, int ValidHours,
    IReadOnlyList<ToolRuleInfo> ToolRules, DateTimeOffset? ChangedAt, string? ChangedBy, int UseHours = 1,
    IReadOnlyList<ConditionalRuleInfo>? ConditionalRules = null);

/// <summary>The approval policy. Replies <see cref="ApprovalSettings"/>.</summary>
public sealed record GetApprovalSettings;

/// <summary>Change the approval policy.</summary>
public sealed record SaveApprovalSettings(
    ApprovalMode Mode, ApprovalTier MediumTier, ApprovalTier HighTier, int BulkMedium, int BulkHigh, int HoldSeconds, int ValidHours,
    ApprovalActor Actor, int UseHours = 1) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.settings.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}

/// <summary>Set, or with <see cref="ToolApprovalRule.Assess"/> clear, one tool's rule.</summary>
public sealed record SetToolApprovalRule(Guid ServerId, string Server, string Tool, ToolApprovalRule Rule, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.rule.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}

/// <summary>The approval policy changed; every node reloads it.</summary>
public sealed record ApprovalSettingsChanged : IBroadcastMessage;
