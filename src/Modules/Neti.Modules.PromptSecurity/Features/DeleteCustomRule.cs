using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Removes an administrator's rule and its exceptions. Detections it recorded keep its name.</summary>
public static class DeleteCustomRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        DeleteCustomRule command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var record = await db.CustomRules.FirstOrDefaultAsync(r => r.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Unchanged();
            return PromptSecurityResult.Ok();
        }
        db.CustomRules.Remove(record);
        await db.Allowances.Where(a => a.RuleId == record.Id).ExecuteDeleteAsync(cancellationToken).ConfigureAwait(false);
        audit.Changed(record.Name);
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
