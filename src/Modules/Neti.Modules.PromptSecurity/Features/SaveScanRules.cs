using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Saves rule settings: on or off, severity, and action under Enforce.</summary>
public static class SaveScanRulesHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        SaveScanRules command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        if (command.Rules.FirstOrDefault(r => RuleCatalog.Find(r.Id) is null && !CustomRules.IsCustom(r.Id)) is { } unknown) {
            return PromptSecurityResult.Fail($"Unknown rule \"{unknown.Id}\".");
        }
        if (command.Rules.Select(r => r.Id).Distinct(StringComparer.Ordinal).Count() != command.Rules.Count) {
            return PromptSecurityResult.Fail("A rule appears twice.");
        }
        var changes = new List<string>();
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var existing = await db.RuleSettings.ToDictionaryAsync(r => r.RuleId, cancellationToken).ConfigureAwait(false);
            var customIds = command.Rules.Select(r => r.Id).Where(CustomRules.IsCustom).ToList();
            var custom = await db.CustomRules.Where(r => customIds.Contains(r.Id)).ToDictionaryAsync(r => r.Id, cancellationToken).ConfigureAwait(false);
            foreach (var rule in command.Rules) {
                if (CustomRules.IsCustom(rule.Id)) {
                    if (custom.GetValueOrDefault(rule.Id) is not { } customRule
                        || (customRule.Enabled == rule.Enabled && customRule.Severity == rule.Severity && customRule.Action == rule.Action)) {
                        continue;
                    }
                    changes.Add($"{customRule.Name}: {(rule.Enabled ? "on" : "off")} {rule.Severity} {rule.Action}");
                    customRule.Enabled = rule.Enabled;
                    customRule.Severity = rule.Severity;
                    customRule.Action = rule.Action;
                    customRule.UpdatedAt = time.GetUtcNow();
                    customRule.UpdatedBy = SettingsChanges.Who(command.Actor);
                    continue;
                }
                var definition = RuleCatalog.Find(rule.Id)!;
                if (!existing.TryGetValue(rule.Id, out var record)) {
                    record = new RuleSettingRecord { RuleId = rule.Id, Enabled = true, Severity = definition.Severity, Action = definition.Action };
                    db.RuleSettings.Add(record);
                }
                if (record.Enabled == rule.Enabled && record.Severity == rule.Severity && record.Action == rule.Action && existing.ContainsKey(rule.Id)) {
                    continue;
                }
                changes.Add($"{rule.Id}: {(rule.Enabled ? "on" : "off")} {rule.Severity} {rule.Action}");
                record.Enabled = rule.Enabled;
                record.Severity = rule.Severity;
                record.Action = rule.Action;
                record.UpdatedAt = time.GetUtcNow();
                record.UpdatedBy = SettingsChanges.Who(command.Actor);
            }
            if (changes.Count == 0) {
                return PromptSecurityResult.Ok();
            }
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.rules.changed", command.Actor, "rules",
            string.Join("; ", changes), cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
