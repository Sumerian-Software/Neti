using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

/// <summary>Reads people, groups and server access for the admin UI.</summary>
public interface IAccessDirectory {
    /// <summary>Every group, by name.</summary>
    ValueTask<IReadOnlyList<AccessGroupInfo>> ListGroupsAsync(CancellationToken cancellationToken);

    /// <summary>Everyone who has signed in, most recent first, then people imported who haven't yet.</summary>
    ValueTask<IReadOnlyList<PersonInfo>> ListPeopleAsync(CancellationToken cancellationToken);

    /// <summary>Access settings of every server that has any.</summary>
    ValueTask<IReadOnlyList<ServerAccessInfo>> ListServersAsync(CancellationToken cancellationToken);

    /// <summary>The tools a server has published, with whether each is offered.</summary>
    ValueTask<IReadOnlyList<ToolInfo>> ListToolsAsync(Guid serverId, CancellationToken cancellationToken);
}

/// <summary>What the gateway asks before it lists or runs a tool.</summary>
public interface IAccessPolicy {
    /// <summary>Whether this person may use the server at all.</summary>
    ValueTask<bool> CanUseServerAsync(string? subject, Guid serverId, CancellationToken cancellationToken);

    /// <summary>Whether the server's tool is offered. Unknown tools follow the server's mode.</summary>
    ValueTask<bool> IsOfferedAsync(Guid serverId, string tool, CancellationToken cancellationToken);

    /// <summary>How an administrator changed the tool, or <see cref="ToolOverride.None"/>.</summary>
    ValueTask<ToolOverride> OverrideAsync(Guid serverId, string tool, CancellationToken cancellationToken);

    /// <summary>Records the tools a server publishes, so administrators can choose among them. Cheap when nothing is new.</summary>
    ValueTask RecordToolsAsync(Guid serverId, IReadOnlyList<SeenTool> tools, CancellationToken cancellationToken);
}

/// <summary>Resolves permissions from roles and the configured owners, live, so a change applies to open sessions.</summary>
public interface IPermissions {
    /// <summary>The person's permissions now.</summary>
    ValueTask<PersonPermissions> ForAsync(string subject, CancellationToken cancellationToken);

    /// <summary>Every role, by name.</summary>
    ValueTask<IReadOnlyList<RoleInfo>> ListRolesAsync(CancellationToken cancellationToken);

    /// <summary>Who owns Neti, as configuration names them: listed subjects and claim rules.</summary>
    OwnerRules Owners { get; }
}

/// <summary>Ownership and first-time setup.</summary>
public interface IOwnership {
    /// <summary>Whether Neti has an owner, named in configuration or claimed with a setup code.</summary>
    ValueTask<bool> HasOwnerAsync(CancellationToken cancellationToken);

    /// <summary>Checks a setup code without using it up. Wrong codes count towards the attempt limit.</summary>
    ValueTask<(SetupCodeCheck Result, int AttemptsLeft)> CheckSetupCodeAsync(string code, CancellationToken cancellationToken);

    /// <summary>Owners added in the admin interface or during setup; configured owners come from <see cref="IPermissions.Owners"/>.</summary>
    ValueTask<IReadOnlyList<OwnerInfo>> ListOwnersAsync(CancellationToken cancellationToken);

    /// <summary>The setup checklist's state.</summary>
    ValueTask<SetupProgress> GetProgressAsync(CancellationToken cancellationToken);
}
