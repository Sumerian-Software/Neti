using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Adds an administrator's rule. Every node compiles it into its policy on the change broadcast.</summary>
public static class CreateCustomRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        CreateCustomRule command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        if (CustomRules.Invalid(command.Rule) is { } error) {
            return PromptSecurityResult.Fail(error);
        }
        var now = time.GetUtcNow();
        var who = SettingsChanges.Who(command.Actor);
        var record = new CustomRuleRecord { Id = CustomRules.NewId(), Enabled = true, CreatedAt = now, CreatedBy = who, UpdatedAt = now, UpdatedBy = who };
        CustomRules.Apply(record, command.Rule);
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            if (await db.CustomRules.CountAsync(cancellationToken).ConfigureAwait(false) >= CustomRules.MaxRules) {
                return PromptSecurityResult.Fail($"There can be at most {CustomRules.MaxRules} custom rules.");
            }
            var names = await db.CustomRules.Select(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (names.Any(n => string.Equals(n, record.Name, StringComparison.OrdinalIgnoreCase))) {
                return PromptSecurityResult.Fail("Another custom rule already has that name.");
            }
            db.CustomRules.Add(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.custom_rule.created", command.Actor, record.Name,
            Describe(record), cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }

    internal static string Describe(CustomRuleRecord r) =>
        $"{r.Kind} \"{(r.Pattern.Length > 200 ? r.Pattern[..200] + "…" : r.Pattern).Replace('\n', '|')}\" {r.Severity} {r.Action}"
        + (r.Secret ? " secret" : "");
}
