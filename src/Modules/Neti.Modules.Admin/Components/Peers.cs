using Neti.Modules.Access.Contracts;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Audit.Contracts;
using Neti.Modules.Auth.Contracts;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Registry.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Admin;

/// <summary>Base for the admin interface's clients of other modules: every question goes by message.</summary>
internal abstract class PeerClient(IWolverineRuntime runtime) {
    protected Task<T> AskAsync<T>(object query, CancellationToken cancellationToken) =>
        new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<T>(query, cancellationToken);
}

/// <summary>The Access module's people, groups and server access.</summary>
internal sealed class AccessDirectoryClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<IReadOnlyList<AccessGroupInfo>> ListGroupsAsync(CancellationToken cancellationToken) =>
        (await AskAsync<AccessGroups>(new ListAccessGroups(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<IReadOnlyList<PersonInfo>> ListPeopleAsync(CancellationToken cancellationToken) =>
        (await AskAsync<People>(new ListPeople(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<IReadOnlyList<ServerAccessInfo>> ListServersAsync(CancellationToken cancellationToken) =>
        (await AskAsync<ServerAccessList>(new ListServerAccess(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<IReadOnlyList<ToolInfo>> ListToolsAsync(Guid serverId, CancellationToken cancellationToken) =>
        (await AskAsync<ServerTools>(new ListServerTools(serverId), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>Imports people from sign-in providers' directories: Auth reads them, Access keeps them.</summary>
internal sealed class PeopleImportClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async Task<IReadOnlyList<SignInDirectory>> DirectoriesAsync() =>
        (await AskAsync<DirectoryList>(new ListDirectories(), CancellationToken.None).ConfigureAwait(false)).Items;

    public async Task<IReadOnlyList<PeopleImportInfo>> ListAsync() =>
        (await AskAsync<PeopleImports>(new ListPeopleImports(), CancellationToken.None).ConfigureAwait(false)).Items;

    public async Task<PeopleImportPreview> PreviewAsync(string provider, IReadOnlyList<ImportGroup> groups) {
        var read = groups.Count == 0 ? new DirectoryMembers([], 0, null) : await AskAsync<DirectoryMembers>(
            new ReadDirectoryMembers(provider, [.. groups.Select(g => new ProviderGroupMatch(g.Id, g.Name))]), CancellationToken.None).ConfigureAwait(false);
        if (read.Problem is not null) {
            return new([], new([], [], 0, [], []), 0, read.Problem);
        }
        var people = read.People.Select(p => new ImportedPerson(p.Subject, p.Name, [.. p.Claims.Select(c => new PersonClaim(c.Type, c.Value))])).ToList();
        var plan = await AskAsync<PeopleImportPlan>(new PlanPeopleImport(provider, people), CancellationToken.None).ConfigureAwait(false);
        return new(people, plan, read.Disabled, null);
    }

    public Task<AccessResult> ApplyAsync(string provider, IReadOnlyList<ImportGroup> groups, PeopleImportPreview preview, AccessActor actor) =>
        AskAsync<AccessResult>(new ImportPeople(provider, groups, preview.People, actor), CancellationToken.None);

    public static string People(int count) => $"{count} {(count == 1 ? "person" : "people")}";

    public static string Summary(PeopleImportPlan plan) => $"{plan.Added.Count} added, {plan.Updated.Count} updated, {plan.Removed.Count} removed";

    public static IReadOnlyList<string> Names(IReadOnlyList<LeavingPerson> people) =>
        [.. people.Take(8).Select(p => p.Name ?? p.Subject), .. people.Count > 8 ? [$"and {people.Count - 8} more"] : Array.Empty<string>()];
}

/// <summary>The people a directory returned and what importing them would change, or why it couldn't be read.</summary>
internal sealed record PeopleImportPreview(IReadOnlyList<ImportedPerson> People, PeopleImportPlan Plan, int Disabled, string? Problem);

/// <summary>The Access module's roles and permissions.</summary>
internal sealed class PermissionsClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<PersonPermissions> ForAsync(string subject, CancellationToken cancellationToken) =>
        await AskAsync<PersonPermissions>(new GetPermissions(subject), cancellationToken).ConfigureAwait(false);

    public async ValueTask<IReadOnlyList<RoleInfo>> ListRolesAsync(CancellationToken cancellationToken) =>
        (await AskAsync<Roles>(new ListRoles(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<OwnerRules> OwnersAsync(CancellationToken cancellationToken) =>
        await AskAsync<OwnerRules>(new GetOwnerRules(), cancellationToken).ConfigureAwait(false);
}

/// <summary>The Access module's owners and setup checklist.</summary>
internal sealed class OwnershipClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<IReadOnlyList<OwnerInfo>> ListOwnersAsync(CancellationToken cancellationToken) =>
        (await AskAsync<Owners>(new ListOwners(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<SetupProgress> GetProgressAsync(CancellationToken cancellationToken) =>
        await AskAsync<SetupProgress>(new GetSetupProgress(), cancellationToken).ConfigureAwait(false);
}

/// <summary>The Registry module's servers.</summary>
internal sealed class ServerDirectoryClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken) =>
        (await AskAsync<McpServerList>(new ListServers(), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>The Audit module's trail.</summary>
internal sealed class AuditLogClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken) =>
        await AskAsync<AuditPage>(new QueryAudit(query), cancellationToken).ConfigureAwait(false);

    public async ValueTask<IReadOnlyList<ServerCallHealth>> ServerHealthAsync(IReadOnlyList<string> servers, CancellationToken cancellationToken) =>
        (await AskAsync<ServerHealthReport>(new GetServerHealth(servers), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<AuditStorage> StorageAsync(CancellationToken cancellationToken) =>
        await AskAsync<AuditStorage>(new GetAuditStorage(), cancellationToken).ConfigureAwait(false);
}

/// <summary>The Audit module's export delivery state.</summary>
internal sealed class AuditExportsClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<IReadOnlyList<AuditExportState>> ListAsync(CancellationToken cancellationToken) =>
        (await AskAsync<AuditExports>(new ListAuditExports(), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>The Audit module's destinations.</summary>
internal sealed class AuditDestinationsClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<IReadOnlyList<AuditDestinationInfo>> ListAsync(CancellationToken cancellationToken) =>
        (await AskAsync<AuditDestinationList>(new ListAuditDestinations(), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>The PromptSecurity module's settings and detections.</summary>
internal sealed class PromptSecurityClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<PromptSecuritySettings> GetSettingsAsync(CancellationToken cancellationToken) =>
        await AskAsync<PromptSecuritySettings>(new GetPromptSecuritySettings(), cancellationToken).ConfigureAwait(false);

    public async ValueTask<DetectionPage> ListDetectionsAsync(DetectionQuery query, CancellationToken cancellationToken) =>
        await AskAsync<DetectionPage>(new ListDetections(query), cancellationToken).ConfigureAwait(false);

    public async ValueTask<IReadOnlyDictionary<string, int>> CountByRuleAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        (await AskAsync<DetectionCounts>(new CountDetectionsByRule(since), cancellationToken).ConfigureAwait(false)).ByRule;

    public async ValueTask<IReadOnlyDictionary<Guid, int>> CountByServerAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        (await AskAsync<ServerDetectionCounts>(new CountDetectionsByServer(since), cancellationToken).ConfigureAwait(false)).ByServer;

    public async ValueTask<DetectionSummary> GetSummaryAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        await AskAsync<DetectionSummary>(new GetDetectionSummary(since), cancellationToken).ConfigureAwait(false);

    public async ValueTask<ScannerHealth> HealthAsync(CancellationToken cancellationToken) =>
        await AskAsync<ScannerHealth>(new GetScannerHealth(), cancellationToken).ConfigureAwait(false);

    public async ValueTask<RuleTestResult> TestCustomRuleAsync(CustomRuleDraft rule, string sample, CancellationToken cancellationToken) =>
        await AskAsync<RuleTestResult>(new TestCustomRule(rule, sample), cancellationToken).ConfigureAwait(false);
}

/// <summary>The Approvals module's requests, policy and notification channels.</summary>
internal sealed class ApprovalsClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<ApprovalPage> ListAsync(ListApprovals query, CancellationToken cancellationToken) =>
        await AskAsync<ApprovalPage>(query, cancellationToken).ConfigureAwait(false);

    public async ValueTask<ApprovalInfo?> GetAsync(Guid id, CancellationToken cancellationToken) =>
        (await AskAsync<ApprovalDetail>(new GetApproval(id), cancellationToken).ConfigureAwait(false)).Approval;

    public async ValueTask<PendingApprovalCounts> CountsAsync(string? viewer, CancellationToken cancellationToken) =>
        await AskAsync<PendingApprovalCounts>(new CountPendingApprovals(viewer), cancellationToken).ConfigureAwait(false);

    public async ValueTask<IReadOnlyList<StandingApprovalInfo>> StandingAsync(CancellationToken cancellationToken) =>
        (await AskAsync<StandingApprovals>(new ListStandingApprovals(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<ApprovalSettings> SettingsAsync(CancellationToken cancellationToken) =>
        await AskAsync<ApprovalSettings>(new GetApprovalSettings(), cancellationToken).ConfigureAwait(false);

    public async ValueTask<ConditionalRulePreview> PreviewAsync(PreviewConditionalRule query, CancellationToken cancellationToken) =>
        await AskAsync<ConditionalRulePreview>(query, cancellationToken).ConfigureAwait(false);

    public async ValueTask<IReadOnlyList<NotificationChannelInfo>> ChannelsAsync(CancellationToken cancellationToken) =>
        (await AskAsync<NotificationChannels>(new ListNotificationChannels(), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>The Auth module's identity providers.</summary>
internal sealed class SignInProvidersClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<SignInPosture> PostureAsync(CancellationToken cancellationToken) =>
        await AskAsync<SignInPosture>(new GetSignInPosture(), cancellationToken).ConfigureAwait(false);

    public async ValueTask<IReadOnlyList<SignInProviderInfo>> AllAsync(CancellationToken cancellationToken) =>
        (await AskAsync<SignInProviderList>(new ListSignInProviders(), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>The Auth module's providers set up in the admin interface.</summary>
internal sealed class SignInStoreClient(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async ValueTask<IReadOnlyList<SignInProviderRecordInfo>> ListAsync(CancellationToken cancellationToken) =>
        (await AskAsync<SignInProviderRecords>(new ListSignInProviderRecords(), cancellationToken).ConfigureAwait(false)).Items;

    public async ValueTask<Uri> RedirectUriAsync(string name, CancellationToken cancellationToken) =>
        (await AskAsync<SignInRedirect>(new GetSignInRedirect(name), cancellationToken).ConfigureAwait(false)).Uri;

    public async ValueTask<string?> CheckDiscoveryAsync(SignInPreset preset, string tenant, CancellationToken cancellationToken) =>
        (await AskAsync<DiscoveryCheck>(new CheckSignInDiscovery(preset, tenant), cancellationToken).ConfigureAwait(false)).Problem;
}
