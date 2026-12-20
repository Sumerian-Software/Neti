using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Removes an allowance; its rule acts on that text again on every node.</summary>
public static class RemoveScanAllowanceHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        RemoveScanAllowance command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging, CancellationToken cancellationToken) {
        var record = await db.Allowances.FirstOrDefaultAsync(a => a.Id == command.Id, cancellationToken).ConfigureAwait(false);
        if (record is null) {
            audit.Unchanged();
            return PromptSecurityResult.Ok();
        }
        db.Allowances.Remove(record);
        audit.Changed($"{record.RuleId} on {record.ServerName}", record.Reason);
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }
}
