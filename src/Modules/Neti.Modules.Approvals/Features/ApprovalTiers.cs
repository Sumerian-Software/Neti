using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;
using Neti.Modules.Approvals.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Approvals;

/// <summary>Who must agree to a call, from the policy, the tool's rule and what the requester's roles allow, asking the Access module.</summary>
public sealed class ApprovalTiers(IWolverineRuntime runtime) {
    internal async ValueTask<ApprovalTier> ForAsync(
        SettingsRecord settings, RuleMatch match, RiskLevel risk, string? subject, CancellationToken cancellationToken) {
        var rule = match.Rule;
        var assessed = risk switch {
            RiskLevel.High => settings.HighTier,
            RiskLevel.Medium => settings.MediumTier,
            _ => ApprovalTier.None,
        };
        var tier = rule switch {
            ToolApprovalRule.Never => ApprovalTier.None,
            ToolApprovalRule.AlwaysConfirm => match.AtLeast && assessed > ApprovalTier.Requester ? assessed : ApprovalTier.Requester,
            ToolApprovalRule.AlwaysApprove => ApprovalTier.SecondPerson,
            _ => assessed,
        };
        if (tier == ApprovalTier.None) {
            return tier;
        }
        if (subject is null) {
            return ApprovalTier.SecondPerson;
        }
        return tier == ApprovalTier.SecondPerson && rule != ToolApprovalRule.AlwaysApprove && await MayConfirmOwnAsync(subject, cancellationToken).ConfigureAwait(false)
            ? ApprovalTier.Requester : tier;
    }

    internal async ValueTask<string?> GroupNameAsync(Guid id, CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<AccessGroups>(new ListAccessGroups(), cancellationToken).ConfigureAwait(false))
            .Items.FirstOrDefault(g => g.Id == id)?.Name;

    internal async ValueTask<IReadOnlyList<Guid>> GroupsOfAsync(string? subject, CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<People>(new ListPeople(), cancellationToken).ConfigureAwait(false))
            .Items.FirstOrDefault(p => p.Subject == subject)?.GroupIds ?? [];

    private async ValueTask<bool> MayConfirmOwnAsync(string subject, CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<PersonPermissions>(new GetPermissions(subject), cancellationToken).ConfigureAwait(false))
            .Has(NetiPermissions.ApprovalsConfirmOwn);
}
