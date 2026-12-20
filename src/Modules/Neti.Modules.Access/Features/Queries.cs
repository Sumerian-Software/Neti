using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>Answers other modules' questions about access, people, roles and setup.</summary>
public static class AccessQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<AccessGroups> Handle(ListAccessGroups query, IAccessDirectory directory, CancellationToken cancellationToken) =>
        new(await directory.ListGroupsAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<People> Handle(ListPeople query, IAccessDirectory directory, CancellationToken cancellationToken) =>
        new(await directory.ListPeopleAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<ServerAccessList> Handle(ListServerAccess query, IAccessDirectory directory, CancellationToken cancellationToken) =>
        new(await directory.ListServersAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<ServerTools> Handle(ListServerTools query, IAccessDirectory directory, CancellationToken cancellationToken) =>
        new(await directory.ListToolsAsync(query.ServerId, cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<UsableServers> Handle(GetUsableServers query, IAccessPolicy policy, CancellationToken cancellationToken) {
        var usable = new List<Guid>();
        foreach (var id in query.ServerIds.Distinct()) {
            if (await policy.CanUseServerAsync(query.Subject, id, cancellationToken).ConfigureAwait(false)) {
                usable.Add(id);
            }
        }
        return new(usable);
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<PersonPermissions> Handle(GetPermissions query, IPermissions permissions, CancellationToken cancellationToken) =>
        await permissions.ForAsync(query.Subject, cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<Roles> Handle(ListRoles query, IPermissions permissions, CancellationToken cancellationToken) =>
        new(await permissions.ListRolesAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<OwnerRules> Handle(GetOwnerRules query, AccessPolicy policy, CancellationToken cancellationToken) =>
        await policy.OwnerRulesAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<OwnershipState> Handle(GetOwnershipState query, IOwnership ownership, CancellationToken cancellationToken) =>
        new(await ownership.HasOwnerAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<Owners> Handle(ListOwners query, IOwnership ownership, CancellationToken cancellationToken) =>
        new(await ownership.ListOwnersAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<SetupCodeResult> Handle(CheckSetupCode query, IOwnership ownership, CancellationToken cancellationToken) {
        var (result, left) = await ownership.CheckSetupCodeAsync(query.Code, cancellationToken).ConfigureAwait(false);
        return new(result, left);
    }

    /// <summary>Wolverine handler.</summary>
    public static async Task<SetupProgress> Handle(GetSetupProgress query, IOwnership ownership, CancellationToken cancellationToken) =>
        await ownership.GetProgressAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<GatewayAccessRules> Handle(GetGatewayAccessRules query, AccessPolicy policy, CancellationToken cancellationToken) =>
        await policy.GatewayRulesAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task Handle(ServerToolsSeen seen, IAccessPolicy policy, CancellationToken cancellationToken) =>
        await policy.RecordToolsAsync(seen.ServerId, seen.Tools, cancellationToken).ConfigureAwait(false);
}
