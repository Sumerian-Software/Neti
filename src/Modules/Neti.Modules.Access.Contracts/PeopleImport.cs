using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Access.Contracts;

/// <summary>A directory group people are imported from.</summary>
public sealed record ImportGroup(string Id, string Name);

/// <summary>Someone read from a provider's directory, with the claims expected at their sign-in.</summary>
public sealed record ImportedPerson(string Subject, string? Name, IReadOnlyList<PersonClaim> Claims);

/// <summary>The directory groups chosen for each provider. Replies <see cref="PeopleImports"/>.</summary>
public sealed record ListPeopleImports;

/// <summary>The imports set up so far.</summary>
public sealed record PeopleImports(IReadOnlyList<PeopleImportInfo> Items);

/// <summary>A provider's chosen groups and when their members were last imported.</summary>
public sealed record PeopleImportInfo(string Provider, IReadOnlyList<ImportGroup> Groups, DateTimeOffset SyncedAt, string SyncedBy);

/// <summary>What importing these people would change. Replies <see cref="PeopleImportPlan"/>.</summary>
public sealed record PlanPeopleImport(string Provider, IReadOnlyList<ImportedPerson> People);

/// <summary>
/// What an import changes. People who have signed in are never touched. Leaving are people who never signed in and are no
/// longer in the groups: Removed go, Kept stay because an access group, role or owner entry names them.
/// </summary>
public sealed record PeopleImportPlan(
    IReadOnlyList<string> Added, IReadOnlyList<string> Updated, int SignedIn, IReadOnlyList<LeavingPerson> Removed, IReadOnlyList<LeavingPerson> Kept);

/// <summary>Someone an import no longer finds.</summary>
public sealed record LeavingPerson(string Subject, string? Name);

/// <summary>
/// Adds people before their first sign-in, and remembers the groups they came from. Grants nothing by itself.
/// No groups stops importing from the provider. Replies <see cref="AccessResult"/>.
/// </summary>
public sealed record ImportPeople(string Provider, IReadOnlyList<ImportGroup> Groups, IReadOnlyList<ImportedPerson> People, AccessActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "access.people.imported";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.AccessManage;
}
