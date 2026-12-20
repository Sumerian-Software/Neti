using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>
/// Scans gateway traffic against the in-memory policy. Each match becomes a queued detection; under Enforce the
/// strongest action of the matching rules decides what happens to the content.
/// </summary>
internal sealed partial class PromptScanner(
    PolicyCache policies, DetectionQueue queue, ScanStats stats, IAuditWriter audit, TimeProvider time,
    IOptions<PromptSecurityOptions> options, ILogger<PromptScanner> logger) : IPromptScanner {
    private const int MaxMatchesPerRule = 5;
    private const int MaxStoredMatch = 2000;

    public async ValueTask<ScanVerdict> ScanAsync(ScanRequest request, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(request);
        Policy? policy = null;
        try {
            policy = await policies.CurrentAsync(cancellationToken).ConfigureAwait(false);
            var mode = policy.ModeFor(request.ServerId);
            if (mode == ScanMode.Off || request.Content.Length == 0) {
                return ScanVerdict.Pass(request.Content);
            }
            var started = Stopwatch.GetTimestamp();
            var findings = Find(policy, request);
            stats.Scanned(started);
            if (findings.Count == 0) {
                return ScanVerdict.Pass(request.Content);
            }

            var outcome = mode == ScanMode.Enforce ? findings.Max(f => f.Rule.Action) : ScanAction.Log;
            await RecordAsync(request, mode, outcome, findings, cancellationToken).ConfigureAwait(false);
            return outcome switch {
                ScanAction.Block => new ScanVerdict(ScanAction.Block, request.Content,
                    $"Neti prompt security blocked this: {string.Join(", ", findings.Where(f => f.Rule.Action == ScanAction.Block).Select(f => f.Rule.Definition.Name).Distinct())}."),
                ScanAction.Redact => new ScanVerdict(ScanAction.Redact, Redact(request.Content, findings), null),
                _ => ScanVerdict.Pass(request.Content),
            };
        } catch (Exception ex) when (ex is RegexMatchTimeoutException or InvalidOperationException or TimeoutException
                                     or Npgsql.NpgsqlException or Microsoft.EntityFrameworkCore.DbUpdateException) {
            stats.Failed();
            LogScanFailed(logger, ex, request.Server, request.Tool);
            var enforcing = policy is null || policy.ModeFor(request.ServerId) == ScanMode.Enforce;
            var refused = enforcing && (policy?.FailMode ?? ScanFailMode.Refuse) == ScanFailMode.Refuse;
            await audit.WriteAsync(new AuditEvent {
                Action = "promptsecurity.scan.failed",
                Outcome = refused ? AuditOutcome.Denied : AuditOutcome.Failure,
                Actor = request.Subject,
                ActorName = request.UserName,
                ClientId = request.ClientId,
                Target = request.Server + "__" + request.Tool,
                Reason = $"{ex.GetType().Name} point={request.Point} {(refused ? "refused" : "let through unscanned")}",
            }, CancellationToken.None).ConfigureAwait(false);
            return refused
                ? new ScanVerdict(ScanAction.Block, request.Content, "Neti prompt security could not scan this, so it was refused. Try again shortly.")
                : ScanVerdict.Pass(request.Content);
        }
    }

    private static List<Finding> Find(Policy policy, ScanRequest request) {
        var findings = new List<Finding>();
        foreach (var rule in policy.Rules) {
            if (!rule.Definition.Points.Contains(request.Point)) {
                continue;
            }
            var taken = new List<Span>();
            foreach (var span in rule.Definition.Find(request.Content)) {
                if (taken.Count == MaxMatchesPerRule) {
                    break;
                }
                if (taken.Any(t => span.Index < t.Index + t.Length && t.Index < span.Index + span.Length)) {
                    continue;
                }
                taken.Add(span);
                var text = request.Content.Substring(span.Index, span.Length);
                if (!rule.Definition.Secret && policy.IsAllowed(rule.Definition.Id, request.ServerId, Clip(text))) {
                    continue;
                }
                findings.Add(new Finding(rule, span, text));
            }
        }
        return findings;
    }

    private async ValueTask RecordAsync(ScanRequest request, ScanMode mode, ScanAction outcome, List<Finding> findings, CancellationToken ct) {
        var now = time.GetUtcNow();
        foreach (var finding in findings) {
            var definition = finding.Rule.Definition;
            var match = definition.Secret ? Mask(finding.Text) : Clip(finding.Text);
            if (request.Point == ScanPoint.ToolDescription
                && queue.SeenRecently(Key(request.ServerId, request.Tool, definition.Id, finding.Text), now)) {
                continue;
            }
            await queue.WriteAsync(new DetectionRecord {
                Id = Guid.CreateVersion7(now),
                At = now,
                Subject = request.Subject,
                UserName = request.UserName,
                ClientId = request.ClientId,
                ClientName = Trim(request.ClientName, 256),
                ServerId = request.ServerId,
                ServerName = request.Server,
                Tool = request.Tool,
                Point = request.Point,
                RuleId = definition.Id,
                RuleName = definition.Name,
                Severity = finding.Rule.Severity,
                RuleAction = finding.Rule.Action,
                Mode = mode,
                Outcome = outcome,
                Excerpt = Excerpt(request.Content, finding, definition.Secret ? match : null, options.Value.ExcerptRadius),
                Match = match,
                Secret = definition.Secret,
                Status = DetectionStatus.Open,
            }, ct).ConfigureAwait(false);
            await audit.WriteAsync(new AuditEvent {
                Action = "promptsecurity.detection",
                Outcome = outcome == ScanAction.Block ? AuditOutcome.Denied : AuditOutcome.Success,
                Actor = request.Subject,
                ActorName = request.UserName,
                ClientId = request.ClientId,
                Target = request.Server + "__" + request.Tool,
                Reason = $"{definition.Id} severity={finding.Rule.Severity} point={request.Point} mode={mode} outcome={outcome}",
            }, ct).ConfigureAwait(false);
        }
    }

    private static string Redact(string content, List<Finding> findings) {
        var spans = findings.Where(f => f.Rule.Action >= ScanAction.Redact).OrderBy(f => f.Span.Index).ToList();
        var builder = new StringBuilder(content.Length);
        var position = 0;
        foreach (var finding in spans) {
            if (finding.Span.Index < position) {
                continue;
            }
            builder.Append(content, position, finding.Span.Index - position)
                .Append("[redacted by Neti: ").Append(finding.Rule.Definition.Name.ToLowerInvariant()).Append(']');
            position = finding.Span.Index + finding.Span.Length;
        }
        return builder.Append(content, position, content.Length - position).ToString();
    }

    private static string Excerpt(string content, Finding finding, string? masked, int radius) {
        var start = Math.Max(0, finding.Span.Index - radius);
        var end = Math.Min(content.Length, finding.Span.Index + finding.Span.Length + radius);
        var before = content[start..finding.Span.Index];
        var after = content[(finding.Span.Index + finding.Span.Length)..end];
        var middle = masked ?? Clip(finding.Text);
        return (start > 0 ? "…" : "") + before + middle + after + (end < content.Length ? "…" : "");
    }

    private static string? Trim(string? text, int max) => text is null ? null : text.Length <= max ? text : text[..max];

    private static string Clip(string text) => text.Length <= MaxStoredMatch ? text : text[..MaxStoredMatch];

    internal static string Mask(string secret) =>
        secret.Length <= 10 ? new string('•', secret.Length) : $"{secret[..6]}…{secret[^3..]}";

    private static string Key(Guid serverId, string tool, string ruleId, string text) =>
        $"{serverId:N}|{tool}|{ruleId}|{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)))}";

    private sealed record Finding(ActiveRule Rule, Span Span, string Text);

    [LoggerMessage(Level = LogLevel.Error, Message = "Prompt security could not scan {Server}__{Tool}")]
    private static partial void LogScanFailed(ILogger logger, Exception ex, string server, string tool);
}
