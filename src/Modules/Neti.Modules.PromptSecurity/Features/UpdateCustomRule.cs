using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Changes an administrator's rule. Its exceptions are dropped when it starts treating matches as credentials.</summary>
public static class UpdateCustomRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        UpdateCustomRule command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        if (CustomRules.Invalid(command.Rule) is { } error) {
            return PromptSecurityResult.Fail(error);
        }
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        CustomRuleRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.CustomRules.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return PromptSecurityResult.Fail("That rule no longer exists.");
            }
            var name = command.Rule.Name.Trim();
            var others = await db.CustomRules.Where(r => r.Id != record.Id).Select(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            if (others.Any(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase))) {
                return PromptSecurityResult.Fail("Another custom rule already has that name.");
            }
            var becameSecret = !record.Secret && command.Rule.Secret;
            CustomRules.Apply(record, command.Rule);
            record.UpdatedAt = time.GetUtcNow();
            record.UpdatedBy = SettingsChanges.Who(command.Actor);
            if (becameSecret) {
                await db.Allowances.Where(a => a.RuleId == record.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            }
            try {
                await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
            } catch (DbUpdateConcurrencyException) {
                return PromptSecurityResult.Fail("Someone else changed this rule at the same time. Reload and try again.");
            }
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.custom_rule.changed", command.Actor, record.Name,
            CreateCustomRuleHandler.Describe(record), cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
