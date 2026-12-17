using Neti.Abstractions.Audit;
using Wolverine;
using Microsoft.EntityFrameworkCore;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Adds an administrator's rule. Every node compiles it into its policy on the change broadcast.</summary>
public static class CreateCustomRuleHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecurityResult> Handle(
        CreateCustomRule command, PromptSecurityDbContext db, AuditScope audit, IMessageContext messaging, TimeProvider time,
        CancellationToken cancellationToken) {
        if (CustomRules.Invalid(command.Rule) is { } error) {
            return audit.Refuse(error);
        }
        var now = time.GetUtcNow();
        var who = SettingsChanges.Who(command.Actor);
        var record = new CustomRuleRecord { Id = CustomRules.NewId(), Enabled = true, CreatedAt = now, CreatedBy = who, UpdatedAt = now, UpdatedBy = who };
        CustomRules.Apply(record, command.Rule);
        if (await db.CustomRules.CountAsync(cancellationToken).ConfigureAwait(false) >= CustomRules.MaxRules) {
            return audit.Refuse($"There can be at most {CustomRules.MaxRules} custom rules.");
        }
        var names = await db.CustomRules.Select(r => r.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        if (names.Any(n => string.Equals(n, record.Name, StringComparison.OrdinalIgnoreCase))) {
            return audit.Refuse("Another custom rule already has that name.");
        }
        db.CustomRules.Add(record);
        audit.Changed(record.Name, Describe(record));
        await messaging.PublishAsync(new PromptSecurityChanged()).ConfigureAwait(false);
        await messaging.PublishAsync(new DetectionsChanged()).ConfigureAwait(false);
        return PromptSecurityResult.Ok();
    }

    internal static string Describe(CustomRuleRecord r) =>
        $"{r.Kind} \"{(r.Pattern.Length > 200 ? r.Pattern[..200] + "…" : r.Pattern).Replace('\n', '|')}\" {r.Severity} {r.Action}"
        + (r.Secret ? " secret" : "");
}
