using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Changes an administrator's rule. Its exceptions are dropped when it starts treating matches as credentials.</summary>
public static class UpdateCustomRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        UpdateCustomRule command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        if (CustomRules.Invalid(command.Rule) is { } error) {
            return audit.Refuse(error);
        }
        var record = await db.CustomRules.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            return audit.Refuse("That rule no longer exists.");
        }
        var name = command.Rule.Name.Trim();
        var others = await db.CustomRules.Where(r => r.Id != record.Id).Select(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (others.Any(n => string.Equals(n, name, StringComparison.OrdinalIgnoreCase))) {
            return audit.Refuse("Another custom rule already has that name.");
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
            return audit.Refuse("Someone else changed this rule at the same time. Reload and try again.");
        }
        audit.Changed(record.Name, CreateCustomRuleHandler.Describe(record));
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
