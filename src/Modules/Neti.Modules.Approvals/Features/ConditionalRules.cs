using System.Text.Json;
using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.Approvals.Contracts;
using Wolverine;

namespace Neti.Modules.Approvals;

/// <summary>Adds or changes a rule with conditions.</summary>
public static class SaveConditionalRuleHandler {
    private const int MaxSubjects = 50;
    private const int MaxArguments = 10;
    private const int MaxValues = 50;
    private const int MaxName = 200;
    private const int MaxValue = 500;
    private const int MaxDescription = 1000;

    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        SaveConditionalRule command, ApprovalsDbContext db, ApprovalsStore store, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(messaging);
        if (Problem(command) is { } problem) {
            return SaveApprovalSettingsHandler.Refuse(audit, problem);
        }
        var others = await db.ConditionalRules.Where(r => r.ServerId == command.ServerId && r.Tool == command.Tool).ToListAsync(cancellationToken).ConfigureAwait(false);
        var record = others.FirstOrDefault(r => r.Id == command.Id);
        if (command.Id is not null && record is null) {
            return SaveApprovalSettingsHandler.Refuse(audit, "That rule no longer exists. Add it again if it's still needed.");
        }
        if (others.Any(r => r != record && command.Conditions.SameAs(r.Parsed))) {
            return SaveApprovalSettingsHandler.Refuse(audit, "There's already a rule with these conditions. Change that one instead.");
        }
        var coversHigh = command.Rule == ToolApprovalRule.Never && command.CoversHigh;
        if (record is null) {
            record = new ConditionalRuleRecord { Id = Guid.CreateVersion7(), ServerId = command.ServerId, Tool = command.Tool, FromRequest = command.FromRequest };
            db.ConditionalRules.Add(record);
        } else if (record.Rule == command.Rule && record.CoversHigh == coversHigh && command.Conditions.SameAs(record.Parsed)) {
            audit.Unchanged();
            return ApprovalResult.Ok();
        }
        (record.Server, record.Rule, record.CoversHigh) = (command.Server, command.Rule, coversHigh);
        record.Conditions = JsonSerializer.Serialize(command.Conditions);
        record.UpdatedAt = store.Time.GetUtcNow();
        record.UpdatedBy = command.Actor.Name ?? command.Actor.Subject;
        audit.Changed($"{command.Server}__{command.Tool}",
            $"{command.Rule}{(coversHigh ? " including high risk" : "")} when {Describe(command.Conditions)}{(record.FromRequest is { } from ? $"; from request {from}" : "")}; rule {record.Id}");
        await messaging.PublishAsync(new ApprovalSettingsChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }

    internal static string Describe(RuleConditions conditions) {
        var text = string.Join("; ", conditions.Describe());
        return text.Length <= MaxDescription ? text : text[..MaxDescription] + "…";
    }

    private static string? Problem(SaveConditionalRule command) {
        var c = command.Conditions;
        if (command.Rule == ToolApprovalRule.Assess || !Enum.IsDefined(command.Rule) || string.IsNullOrWhiteSpace(command.Tool) || command.Tool.Length > 128) {
            return "Choose a tool and a rule.";
        }
        if (c is null || c.People is null || c.Groups is null || c.Arguments is null || c.IsEmpty) {
            return "Add at least one condition, or make the rule cover every call to the tool.";
        }
        if (c.Operation is { } operation && (string.IsNullOrWhiteSpace(operation) || operation.Length > ToolOperation.MaxLength)) {
            return $"Enter an operation of at most {ToolOperation.MaxLength} characters.";
        }
        if (c.People.Count > MaxSubjects || c.Groups.Count > MaxSubjects) {
            return $"A rule can name at most {MaxSubjects} people and {MaxSubjects} groups. Use a group for more.";
        }
        if (c.People.Any(p => string.IsNullOrWhiteSpace(p.Id)) || c.Groups.Any(g => !Guid.TryParse(g.Id, out _))) {
            return "Choose the people and groups again.";
        }
        if (c.Arguments.Count > MaxArguments) {
            return $"A rule can check at most {MaxArguments} arguments.";
        }
        if (c.Arguments.GroupBy(a => a.Name, StringComparer.OrdinalIgnoreCase).FirstOrDefault(g => g.Count() > 1) is { } twice) {
            return $"\"{twice.Key}\" is there twice. Put its values in one condition.";
        }
        return c.Arguments.Select(Problem).FirstOrDefault(p => p is not null);
    }

    private static string? Problem(RuleArgument argument) {
        if (string.IsNullOrWhiteSpace(argument.Name) || argument.Name.Length > MaxName || argument.Name.Split('.').Any(s => s.Length == 0 || s != s.Trim())) {
            return "Enter each argument's name, with a dot between names for one inside another, such as body.action.";
        }
        if (CheckToolCallHandler.IsSecret(argument.Name.Split('.')[^1])) {
            return $"\"{argument.Name}\" looks like a secret, so a rule can't check its value.";
        }
        if (!Enum.IsDefined(argument.Kind) || argument.Values is not { Count: > 0 and <= MaxValues } || argument.Values.Any(v => string.IsNullOrEmpty(v) || v.Length > MaxValue)) {
            return $"Enter 1 to {MaxValues} values for \"{argument.Name}\", each at most {MaxValue} characters.";
        }
        if (argument.Values.Any(v => v.Contains("[redacted by Neti:", StringComparison.Ordinal))) {
            return $"\"{argument.Name}\" was redacted by prompt security, so a rule can't check its value.";
        }
        return argument.Kind switch {
            RuleValueKind.Number when !argument.Values.All(v => IsKind(v, JsonValueKind.Number)) => $"Enter numbers for \"{argument.Name}\".",
            RuleValueKind.TrueFalse when argument.Values is not ["true" or "false"] => $"Enter true or false for \"{argument.Name}\".",
            _ => null,
        };
    }

    private static bool IsKind(string json, JsonValueKind kind) {
        try {
            using var document = JsonDocument.Parse(json);
            return document.RootElement.ValueKind == kind && json == document.RootElement.GetRawText();
        } catch (JsonException) {
            return false;
        }
    }
}

/// <summary>Removes a rule with conditions.</summary>
public static class RemoveConditionalRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ApprovalResult> Handle(
        RemoveConditionalRule command, ApprovalsDbContext db, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(command);
        ArgumentNullException.ThrowIfNull(db);
        ArgumentNullException.ThrowIfNull(audit);
        ArgumentNullException.ThrowIfNull(messaging);
        var record = await db.ConditionalRules.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Unchanged();
            return ApprovalResult.Ok();
        }
        db.ConditionalRules.Remove(record);
        audit.Changed($"{record.Server}__{record.Tool}", $"Removed: {record.Rule} when {SaveConditionalRuleHandler.Describe(record.Parsed)}; rule {record.Id}");
        await messaging.PublishAsync(new ApprovalSettingsChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new ApprovalChanged(Guid.Empty)).ConfigureAwait(false);
        return ApprovalResult.Ok();
    }
}

/// <summary>Shows which recorded requests a rule would have applied to.</summary>
public static class PreviewConditionalRuleHandler {
    private const int MaxChecked = 500;
    private const int MaxShown = 5;
    private static readonly TimeSpan Period = TimeSpan.FromDays(30);

    /// <summary>Wolverine handler.</summary>
    public static async Task<ConditionalRulePreview> Handle(PreviewConditionalRule query, ApprovalsStore store, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(store);
        var since = store.Time.GetUtcNow() - Period;
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var recent = await db.Approvals.AsNoTracking().Where(a => a.ServerId == query.ServerId && a.Tool == query.Tool && a.RequestedAt >= since)
                .OrderByDescending(a => a.RequestedAt).Take(MaxChecked).ToListAsync(cancellationToken).ConfigureAwait(false);
            var rule = new ConditionalRuleInfo(Guid.Empty, query.ServerId, "", query.Tool, query.Rule, query.Conditions, query.CoversHigh, null, default, "");
            var matched = recent.Where(a => query.Conditions.IsEmpty || RuleMatcher.Matches(rule, a.Risk, ToolOperation.FromStored(a.Operation), a.Subject, [], RuleMatcher.Parse(a.ArgumentsJson), loosely: true)).ToList();
            return new(recent.Count, matched.Count, [.. matched.Take(MaxShown).Select(ApprovalQueryHandler.Info)]);
        }
    }
}
