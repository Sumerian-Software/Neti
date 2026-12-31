using Neti.Abstractions.Security;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Messaging;

namespace Neti.Modules.PromptSecurity.Contracts;

/// <summary>How the gateway treats what it scans.</summary>
public enum ScanMode {
    /// <summary>Nothing is scanned.</summary>
    Off,

    /// <summary>Detections are recorded; nothing is changed.</summary>
    Monitor,

    /// <summary>Each rule's action is applied.</summary>
    Enforce,
}

/// <summary>What happens to a call when the scanner itself fails.</summary>
public enum ScanFailMode {
    /// <summary>The call is refused.</summary>
    Refuse,

    /// <summary>The call goes through unscanned.</summary>
    Allow,
}

/// <summary>How serious a detection is.</summary>
public enum Risk {
    /// <summary>Low.</summary>
    Low,

    /// <summary>Medium.</summary>
    Medium,

    /// <summary>High.</summary>
    High,

    /// <summary>Critical.</summary>
    Critical,
}

/// <summary>Where in a call content is scanned.</summary>
public enum ScanPoint {
    /// <summary>Arguments sent to a tool.</summary>
    ToolArguments,

    /// <summary>What a tool returned.</summary>
    ToolResult,

    /// <summary>A tool's published description.</summary>
    ToolDescription,
}

/// <summary>What a rule does under Enforce, and what the gateway did.</summary>
public enum ScanAction {
    /// <summary>Recorded only.</summary>
    Log,

    /// <summary>The match is replaced before the model sees it.</summary>
    Redact,

    /// <summary>The call is refused.</summary>
    Block,
}

/// <summary>Where a detection is in triage.</summary>
public enum DetectionStatus {
    /// <summary>Not looked at yet.</summary>
    Open,

    /// <summary>Looked at; the rule stays as it is.</summary>
    Reviewed,

    /// <summary>Not an attack.</summary>
    FalsePositive,

    /// <summary>Covered by an exception.</summary>
    Excepted,
}

/// <summary>Content to scan, and who and what it belongs to.</summary>
public sealed record ScanRequest(
    ScanPoint Point, Guid ServerId, string Server, string Tool, string Content, string? Subject, string? UserName, string? ClientId,
    string? ClientName = null);

/// <summary>
/// The scanner's decision. Content is the text to pass on (redacted when Outcome is Redact); Message explains a Block
/// to the client.
/// </summary>
public sealed record ScanVerdict(ScanAction Outcome, string Content, string? Message) {
    /// <summary>Pass the content on unchanged.</summary>
    public static ScanVerdict Pass(string content) => new(ScanAction.Log, content, null);
}

/// <summary>Who made a change, for the audit trail.</summary>
public sealed record ScanActor(string Subject, string? Name) : IAuditActor;

/// <summary>How a custom rule matches.</summary>
public enum CustomRuleKind {
    /// <summary>Any of a list of phrases, one per line, ignoring case.</summary>
    Phrases,

    /// <summary>A regular expression, ignoring case, run in linear time (no lookarounds or backreferences).</summary>
    Pattern,
}

/// <summary>A rule and its current settings. Kind and Pattern are set only for custom rules.</summary>
public sealed record ScanRuleInfo(
    string Id, string Name, string Description, IReadOnlyList<ScanPoint> Points, bool Enabled, Risk Severity, ScanAction Action, bool Secret,
    bool Custom = false, CustomRuleKind? Kind = null, string? Pattern = null);

/// <summary>A custom rule as an administrator defines it. Pattern holds the phrases, one per line, or the expression.</summary>
public sealed record CustomRuleDraft(
    string Name, string? Description, CustomRuleKind Kind, string Pattern, IReadOnlyList<ScanPoint> Points, Risk Severity, ScanAction Action,
    bool Secret);

/// <summary>What a custom rule would match in sample text, or why it can't be used.</summary>
public sealed record RuleTestResult(string? Error, IReadOnlyList<string> Matches);

/// <summary>A scoped allowance: one rule ignores one exact text on one server until it expires.</summary>
public sealed record ScanAllowanceInfo(
    Guid Id, string RuleId, string Rule, Guid ServerId, string Server, string Match, DateTimeOffset ExpiresAt, string Reason, string CreatedBy);

/// <summary>A server's own mode; null follows the gateway.</summary>
public sealed record ServerScanModeInfo(Guid ServerId, string Server, ScanMode? Mode);

/// <summary>Gateway-wide settings, with who last changed the mode and why.</summary>
public sealed record PromptSecuritySettings(
    ScanMode Mode, ScanFailMode FailMode, DateTimeOffset? ModeChangedAt, string? ModeChangedBy, string? ModeReason,
    IReadOnlyList<ScanRuleInfo> Rules, IReadOnlyList<ScanAllowanceInfo> Allowances, IReadOnlyList<ServerScanModeInfo> Servers);

/// <summary>
/// A recorded detection. Secret matches are masked before they are stored. Each History entry is
/// <c>&lt;ISO 8601 time&gt;\t&lt;text&gt;</c>, oldest first.
/// </summary>
public sealed record DetectionInfo(
    Guid Id, DateTimeOffset At, string? Subject, string? UserName, string? ClientId, string? ClientName, Guid ServerId, string Server, string Tool,
    ScanPoint Point, string RuleId, string Rule, Risk Severity, ScanAction RuleAction, ScanMode Mode, ScanAction Outcome,
    string Excerpt, string Match, bool Secret, DetectionStatus Status, IReadOnlyList<string> History);

/// <summary>
/// Filters for listing detections; null means any. Search also matches rule names. WouldOutcome selects detections
/// recorded outside Enforce whose rule would have taken that action; RuleAction selects by the rule's own action.
/// </summary>
public sealed record DetectionQuery(
    DateTimeOffset Since, DetectionStatus? Status = null, ScanAction? Outcome = null, IReadOnlyList<Risk>? Severities = null,
    string? RuleId = null, Guid? ServerId = null, string? Search = null, int Skip = 0, int Take = 100, ScanAction? WouldOutcome = null,
    ScanAction? RuleAction = null, Guid? Id = null);

/// <summary>One page of detections and how many match in total.</summary>
public sealed record DetectionPage(IReadOnlyList<DetectionInfo> Items, int Total);

/// <summary>
/// Totals over a time range, every status included except where the name says otherwise. Scanned counts whole days.
/// WouldBlock and WouldRedact count detections recorded outside Enforce whose rule would have blocked or redacted them.
/// </summary>
public sealed record DetectionSummary(
    long Scanned, int Detections, int Open, int Blocked, int Redacted, int FalsePositives, int WouldBlock, int WouldRedact);

/// <summary>This node's scanner health; timings cover scans since this node started.</summary>
public sealed record ScannerHealth(bool Healthy, int FailuresLastHour, double P95Milliseconds, DateTimeOffset NodeStartedAt);

/// <summary>Set the gateway mode. A reason is required when it weakens scanning.</summary>
public sealed record SetScanMode(ScanMode Mode, string? Reason, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.mode.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Set what happens when the scanner fails. Letting calls through needs a reason.</summary>
public sealed record SetScanFailMode(ScanFailMode FailMode, string? Reason, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.failmode.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Set or clear a server's own mode. A reason is required when it weakens scanning.</summary>
public sealed record SetServerScanMode(Guid ServerId, string Server, ScanMode? Mode, string? Reason, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.server_mode.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>A rule's settings in a save.</summary>
public sealed record ScanRuleSetting(string Id, bool Enabled, Risk Severity, ScanAction Action);

/// <summary>Save rule settings.</summary>
public sealed record SaveScanRules(IReadOnlyList<ScanRuleSetting> Rules, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.rules.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Add a custom rule.</summary>
public sealed record CreateCustomRule(CustomRuleDraft Rule, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.custom_rule.created";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Change a custom rule.</summary>
public sealed record UpdateCustomRule(string Id, CustomRuleDraft Rule, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.custom_rule.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Remove a custom rule and its exceptions. Its detections are kept.</summary>
public sealed record DeleteCustomRule(string Id, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.custom_rule.deleted";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Move detections to a triage status.</summary>
public sealed record SetDetectionStatus(IReadOnlyList<Guid> Ids, DetectionStatus Status, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.detection.triaged";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecurityDetectionsTriage;
}

/// <summary>Allow a detection's exact match for its rule on its server for a number of days.</summary>
public sealed record CreateScanAllowance(Guid DetectionId, int Days, string Reason, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.allowance.created";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Remove an allowance.</summary>
public sealed record RemoveScanAllowance(Guid Id, ScanActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "promptsecurity.allowance.removed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.SecuritySettingsManage;
}

/// <summary>Outcome of a prompt security command.</summary>
public sealed record PromptSecurityResult(bool Succeeded, string? Error) {
    /// <summary>A successful result.</summary>
    public static PromptSecurityResult Ok() => new(true, null);

    /// <summary>A refused command, with a message for people.</summary>
    public static PromptSecurityResult Fail(string error) => new(false, error);
}

/// <summary>Prompt security settings changed; every node reloads its policy.</summary>
public sealed record PromptSecurityChanged : IBroadcastMessage;

/// <summary>Detections were recorded or triaged; open admin pages refresh what they show.</summary>
public sealed record DetectionsChanged : IBroadcastMessage;

/// <summary>Rules set to Block refused content under Enforce.</summary>
public sealed record DetectionsBlocked(IReadOnlyList<BlockedDetection> Items);

/// <summary>
/// A blocked detection without its matched text, which can hold client data. RepeatKey is the same for the same text
/// under the same rule on the same server.
/// </summary>
public sealed record BlockedDetection(
    Guid Id, DateTimeOffset At, string? Subject, string? UserName, string? ClientName, string Server, string Tool, ScanPoint Point, string Rule,
    Risk Severity, string RepeatKey);

/// <summary>Scans content passing through the gateway. Replies <see cref="ScanVerdict"/>.</summary>
public sealed record ScanContent(ScanRequest Request);

/// <summary>The prompt security settings. Replies <see cref="PromptSecuritySettings"/>.</summary>
public sealed record GetPromptSecuritySettings;

/// <summary>A page of detections. Replies <see cref="DetectionPage"/>.</summary>
public sealed record ListDetections(DetectionQuery Query);

/// <summary>Detections per rule since a time. Replies <see cref="DetectionCounts"/>.</summary>
public sealed record CountDetectionsByRule(DateTimeOffset Since);

/// <summary>Detections per server since a time. Replies <see cref="ServerDetectionCounts"/>.</summary>
public sealed record CountDetectionsByServer(DateTimeOffset Since);

/// <summary>Detections per rule id.</summary>
public sealed record DetectionCounts(IReadOnlyDictionary<string, int> ByRule);

/// <summary>Detections per server id.</summary>
public sealed record ServerDetectionCounts(IReadOnlyDictionary<Guid, int> ByServer);

/// <summary>Totals since a time. Replies <see cref="DetectionSummary"/>.</summary>
public sealed record GetDetectionSummary(DateTimeOffset Since);

/// <summary>This node's scanner health. Replies <see cref="ScannerHealth"/>.</summary>
public sealed record GetScannerHealth;

/// <summary>Tries a custom rule against a sample. Replies <see cref="RuleTestResult"/>.</summary>
public sealed record TestCustomRule(CustomRuleDraft Rule, string Sample);
