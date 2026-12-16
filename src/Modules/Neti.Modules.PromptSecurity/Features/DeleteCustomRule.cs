using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Removes an administrator's rule and its exceptions. Detections it recorded keep its name.</summary>
public static class DeleteCustomRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        DeleteCustomRule command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        CustomRuleRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.CustomRules.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return PromptSecurityResult.Ok();
            }
            db.CustomRules.Remove(record);
            await db.Allowances.Where(a => a.RuleId == record.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.custom_rule.deleted", command.Actor, record.Name,
            null, cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
