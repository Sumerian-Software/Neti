using Microsoft.EntityFrameworkCore;
using Neti.Abstractions.Audit;
using Neti.Modules.PromptSecurity.Contracts;
using Wolverine;

namespace Neti.Modules.PromptSecurity;

/// <summary>Removes an allowance; its rule acts on that text again on every node.</summary>
public static class RemoveScanAllowanceHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        RemoveScanAllowance command, PromptSecurityStore store, IAuditWriter audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var db = await store.OpenAsync(cancellationToken).ConfigureAwait(false);
        AllowanceRecord? record;
        await using (db.ConfigureAwait(false)) {
            record = await db.Allowances.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
            if (record is null) {
                return PromptSecurityResult.Ok();
            }
            db.Allowances.Remove(record);
            await db.SaveChangesAsync(cancellationToken).ConfigureAwait(false);
        }
        await SettingsChanges.ChangedAsync(audit, messaging, "promptsecurity.allowance.removed", command.Actor,
            $"{record.RuleId} on {record.ServerName}", record.Reason, cancellationToken).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
