using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Approvals.Contracts;
using Neti.Persistence;
using Wolverine.EntityFrameworkCore;

namespace Neti.Modules.Approvals;

/// <summary>
/// Decides what the gateway does with a tool call: runs it, uses an approval already granted for exactly this call, or
/// opens a request for the requester to confirm or someone else to approve. Calls that need nothing never touch the database.
/// </summary>
public static class CheckToolCallHandler {
    private const int MaxArguments = 64 * 1024;
    private const int MaxPendingPerPerson = 20;

    private static readonly System.Text.RegularExpressions.Regex SecretKey =
        new(@"pass(word|wd|phrase)?|pwd|secret|token|api[_-]?key|private[_-]?key|credential|connection[_-]?string",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase | System.Text.RegularExpressions.RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(200));
    private static readonly TimeSpan RecentDenial = TimeSpan.FromHours(1);

    /// <summary>Wolverine handler.</summary>
    public static async Task<ToolCallCheck> Handle(
        CheckToolCall call, ApprovalPolicy policy, ApprovalTiers tiers, ApprovalsStore store, IDbContextOutbox outbox, ApprovalLinks links, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(call);
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(tiers);
        ArgumentNullException.ThrowIfNull(store);
        var current = await policy.CurrentAsync(cancellationToken).ConfigureAwait(false);
        var operation = ToolOperation.Find(call.ArgumentsJson, call.Hints.OperationArgument);
        return (current.Settings.Mode == ApprovalMode.Off ? Run() : await CheckAsync(call, operation, current, tiers, store, outbox, links, cancellationToken).ConfigureAwait(false))
            with { Operation = operation?.Name };
    }

    private static async Task<ToolCallCheck> CheckAsync(
        CheckToolCall call, ToolOperation? operation, LoadedPolicy policy, ApprovalTiers tiers,
        ApprovalsStore store, IDbContextOutbox outbox, ApprovalLinks links, CancellationToken cancellationToken) {
        var settings = policy.Settings;
        var assessment = RiskAssessor.Assess(call.Tool, call.Hints, call.ArgumentsJson, settings.BulkMedium, settings.BulkHigh, operation);
        var reasons = assessment.Reasons.ToList();
        var groups = call.GroupIds ?? [];
        var match = policy.RuleFor(call.ServerId, call.Tool, assessment.Risk, operation, call.Subject, groups, call.ArgumentsJson);
        var tier = await tiers.ForAsync(settings, match, assessment.Risk, call.Subject, cancellationToken).ConfigureAwait(false);
        if (tier == ApprovalTier.None) {
            return Run(assessment.Risk, reasons);
        }
        var secondPerson = match.Rule == ToolApprovalRule.AlwaysApprove;
        if (secondPerson) {
            reasons.Insert(0, match.Conditional ? SecondPersonReasons.Calls : SecondPersonReasons.Tool);
        } else if (match.Rule == ToolApprovalRule.AlwaysConfirm) {
            reasons.Insert(0, match.Conditional ? "an administrator's rule requires approval for calls like this" : "an administrator requires approval for this tool");
        }

        var arguments = Canonical(call.ArgumentsJson);
        var hash = Hash(call.Subject, call.ServerId, call.Tool, arguments);
        var now = store.Time.GetUtcNow();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            if (settings.Mode == ApprovalMode.Monitor) {
                var monitored = NewRecord(call, operation, arguments, hash, assessment.Risk, tier, reasons, ApprovalState.Monitored, now, now);
                db.Approvals.Add(monitored);
                await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, Audit("approval.monitored", call, operation, tier, reasons), new ApprovalChanged(monitored.Id)).ConfigureAwait(false);
                return Run(assessment.Risk, reasons);
            }

            var used = await db.Approvals
                .Where(a => a.ArgumentsHash == hash && a.State == ApprovalState.Approved && a.ExpiresAt > now && a.Tier >= tier)
                .OrderBy(a => a.RequestedAt).Select(a => a.Id).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (used != Guid.Empty && await UseAsync(db, used, now, cancellationToken).ConfigureAwait(false)) {
                await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, Audit("approval.used", call, operation, tier, reasons, used), new ApprovalChanged(used)).ConfigureAwait(false);
                return new ToolCallCheck(ToolCallVerdict.Run, used, assessment.Risk, reasons, null, null);
            }

            var label = ToolLabels.Label(call.Tool, operation?.Name);
            var standing = assessment.Risk == RiskLevel.High || secondPerson ? null : await db.Standing
                .Where(s => s.RevokedAt == null && (s.ExpiresAt == null || s.ExpiresAt > now) && s.ServerId == call.ServerId && (s.Tool == call.Tool || s.Tool == label)
                    && (s.GroupId != null ? groups.Contains(s.GroupId.Value) : s.Subject == null || s.Subject == call.Subject))
                .OrderBy(s => s.Subject == null).ThenBy(s => s.GroupId != null).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (standing is not null) {
                standing.LastUsedAt = now;
                standing.Uses++;
                var covered = NewRecord(call, operation, arguments, hash, assessment.Risk, tier, reasons, ApprovalState.Used, now, now);
                covered.StandingId = standing.Id;
                (covered.DecidedBy, covered.DecidedByName, covered.DecidedAt, covered.UsedAt) = (standing.GrantedBy, standing.GrantedByName, standing.GrantedAt, now);
                db.Approvals.Add(covered);
                await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, new AuditRecorded(new AuditEvent {
                    Action = "approval.standing.used",
                    Outcome = AuditOutcome.Success,
                    Actor = call.Subject,
                    ActorName = call.PersonName,
                    ClientId = call.ClientName,
                    Target = $"{call.Server}__{ToolLabels.Label(call.Tool, operation?.Name)}",
                    Reason = $"standing {standing.Id}: request {covered.Id}",
                }), new ApprovalChanged(covered.Id)).ConfigureAwait(false);
                return new ToolCallCheck(ToolCallVerdict.Run, covered.Id, assessment.Risk, reasons, null, null);
            }
            if (call.ArgumentsJson.Length > MaxArguments) {
                return Refuse(assessment.Risk, reasons, $"its arguments are over {MaxArguments / 1024} KB, too large for anyone to review. Split it into smaller calls");
            }

            var denied = await db.Approvals
                .Where(a => a.ArgumentsHash == hash && a.State == ApprovalState.Denied && a.DecidedAt > now - RecentDenial && a.DecidedBy != a.Subject)
                .OrderByDescending(a => a.DecidedAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            if (denied is not null) {
                return new ToolCallCheck(ToolCallVerdict.Refuse, denied.Id, denied.Risk, denied.Reasons,
                    $"{denied.DecidedByName ?? "An approver"} denied it at {denied.DecidedAt?.UtcDateTime:yyyy-MM-dd HH:mm} UTC"
                    + (denied.Comment is null ? "" : $" with the note \"{denied.Comment}\""), null);
            }

            var pending = await db.Approvals
                .Where(a => a.ArgumentsHash == hash && a.State == ApprovalState.Pending && a.ExpiresAt > now && a.Tier >= tier)
                .OrderByDescending(a => a.RequestedAt).FirstOrDefaultAsync(cancellationToken).ConfigureAwait(false);
            var channels = await db.Channels.CountAsync(c => c.Enabled && c.Approvals && c.LastError == null, cancellationToken).ConfigureAwait(false);
            if (pending is not null) {
                if (assessment.Risk > pending.Risk || tier < pending.Tier || pending.Operation != operation?.Stored) {
                    if (assessment.Risk >= pending.Risk) {
                        (pending.Risk, pending.Reasons) = (assessment.Risk, reasons);
                    }
                    pending.Tier = tier;
                    pending.Operation = operation?.Stored;
                    await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, Audit("approval.reassessed", call, operation, pending.Tier, reasons, pending.Id),
                        new ApprovalChanged(pending.Id)).ConfigureAwait(false);
                }
                return Waiting(pending.Id, pending.Tier, pending.Risk, pending.Reasons, pending.ExpiresAt, links, settings.HoldSeconds, channels);
            }

            if (call.Subject is not null && await db.Approvals.CountAsync(a => a.Subject == call.Subject && a.State == ApprovalState.Pending && a.ExpiresAt > now,
                    cancellationToken).ConfigureAwait(false) >= MaxPendingPerPerson) {
                return Refuse(assessment.Risk, reasons,
                    $"you already have {MaxPendingPerPerson} requests waiting for a decision. Withdraw some, or wait for them to be decided");
            }
            var expires = now.AddHours(settings.ValidHours);
            var record = NewRecord(call, operation, arguments, hash, assessment.Risk, tier, reasons, ApprovalState.Pending, now, expires);
            db.Approvals.Add(record);
            List<object> messages = [Audit("approval.requested", call, operation, tier, reasons, record.Id), new ApprovalChanged(record.Id)];
            var askReason = tier == ApprovalTier.SecondPerson && call.CanAskReason && call.Subject is not null;
            if (tier == ApprovalTier.SecondPerson) {
                messages.Add(askReason ? new DelayedMessage(new ApprovalRequested(record.Id), ReasonWait) : new ApprovalRequested(record.Id));
            }
            await ModuleOutbox.SaveAsync(outbox, db, cancellationToken, [.. messages]).ConfigureAwait(false);
            return Waiting(record.Id, tier, assessment.Risk, reasons, expires, links, settings.HoldSeconds, channels) with { AskReason = askReason };
        }
    }

    /// <summary>How long approvers wait for the requester's reason before they're notified without it.</summary>
    internal static readonly TimeSpan ReasonWait = TimeSpan.FromMinutes(2);

    internal static async Task<bool> UseAsync(ApprovalsDbContext db, Guid id, DateTimeOffset now, CancellationToken ct) =>
        await db.Approvals.Where(a => a.Id == id && a.State == ApprovalState.Approved && a.ExpiresAt > now)
            .ExecuteUpdateAsync(u => u.SetProperty(a => a.State, ApprovalState.Used).SetProperty(a => a.UsedAt, now), ct).ConfigureAwait(false) == 1;

    private static ToolCallCheck Refuse(RiskLevel risk, IReadOnlyList<string> reasons, string why) =>
        new(ToolCallVerdict.Refuse, null, risk, reasons, why, null);

    private static ToolCallCheck Run(RiskLevel risk = RiskLevel.None, IReadOnlyList<string>? reasons = null) =>
        new(ToolCallVerdict.Run, null, risk, reasons ?? [], null, null);

    private static ToolCallCheck Waiting(
        Guid id, ApprovalTier tier, RiskLevel risk, IReadOnlyList<string> reasons, DateTimeOffset expires, ApprovalLinks links, int holdSeconds, int channels) =>
        tier == ApprovalTier.Requester
            ? new(ToolCallVerdict.Confirm, id, risk, reasons, links.Confirm(id).ToString(), expires)
            : new(ToolCallVerdict.AwaitApproval, id, risk, reasons, links.Review(id).ToString(), expires, holdSeconds, channels, links.Confirm(id).ToString());

    private static ApprovalRecord NewRecord(
        CheckToolCall call, ToolOperation? operation, string arguments, string hash, RiskLevel risk, ApprovalTier tier, List<string> reasons, ApprovalState state,
        DateTimeOffset now, DateTimeOffset expires) => new() {
            Id = Guid.CreateVersion7(),
            RequestedAt = now,
            Subject = call.Subject,
            PersonName = Trim(Plain(call.PersonName), 256),
            ClientName = Trim(Plain(call.ClientName), 256),
            ServerId = call.ServerId,
            Server = call.Server,
            Tool = Trim(call.Tool, 128)!,
            Operation = operation?.Stored,
            ArgumentsJson = arguments.Length <= MaxArguments ? Mask(arguments) : JsonSerializer.Serialize(new { truncated = Mask(arguments)[..4000] }),
            ArgumentsHash = hash,
            Client = ClientFinder.Find(arguments, call.Hints.ClientArgument),
            Risk = risk,
            Tier = tier,
            Reasons = reasons,
            State = state,
            ExpiresAt = expires,
        };

    private static AuditRecorded Audit(string action, CheckToolCall call, ToolOperation? operation, ApprovalTier tier, IReadOnlyList<string> reasons, Guid? id = null) => new(new AuditEvent {
        Action = action,
        Outcome = AuditOutcome.Success,
        Actor = call.Subject,
        ActorName = call.PersonName,
        ClientId = call.ClientName,
        Target = $"{call.Server}__{ToolLabels.Label(call.Tool, operation?.Name)}",
        Reason = $"{(id is null ? "" : $"request {id}: ")}{(tier == ApprovalTier.Requester ? "requester confirms" : "second person approves")}; {string.Join("; ", reasons)}",
    });

    internal static string Canonical(string json) {
        try {
            return Sort(JsonNode.Parse(string.IsNullOrWhiteSpace(json) ? "{}" : json))?.ToJsonString() ?? "{}";
        } catch (JsonException) {
            return json;
        }
    }

    private static JsonNode? Sort(JsonNode? node) => node switch {
        JsonObject o => new JsonObject(o.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => KeyValuePair.Create(p.Key, Sort(p.Value?.DeepClone())))),
        JsonArray a => new JsonArray([.. a.Select(i => Sort(i?.DeepClone()))]),
        null => null,
        _ => node.DeepClone(),
    };

    private static string Hash(string? subject, Guid serverId, string tool, string arguments) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes($"{subject}\n{serverId}\n{tool}\n{arguments}")));

    internal static string? Plain(string? value) =>
        value is null ? null : string.Join(' ', value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).Where(c => !char.IsControl(c)).Aggregate(new StringBuilder(), (b, c) => b.Append(c)).ToString();

    /// <summary>Hides values under secret-looking keys in what's stored and shown; the hash still covers the original.</summary>
    internal static string Mask(string json) {
        try {
            var node = JsonNode.Parse(json);
            return node is null ? json : MaskNode(node).ToJsonString();
        } catch (JsonException) {
            return json;
        }
    }

    internal static bool IsSecret(string name) => SecretKey.IsMatch(name);

    private static JsonNode MaskNode(JsonNode node) {
        switch (node) {
            case JsonObject o:
                foreach (var key in o.Select(p => p.Key).ToList()) {
                    if (o[key] is JsonValue && IsSecret(key)) {
                        o[key] = "[hidden by Neti]";
                    } else if (o[key] is { } child) {
                        MaskNode(child);
                    }
                }
                break;
            case JsonArray a:
                foreach (var item in a.OfType<JsonNode>()) {
                    MaskNode(item);
                }
                break;
        }
        return node;
    }

    private static string? Trim(string? value, int max) => value is null || value.Length <= max ? value : value[..max];
}
