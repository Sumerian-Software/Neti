using Neti.Modules.Access.Contracts;
using Neti.Modules.Audit.Contracts;
using Neti.Modules.Auth.Contracts;
using Neti.Modules.Connections.Contracts;
using Neti.Modules.PromptSecurity.Contracts;
using Neti.Modules.Registry.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Gateway;

/// <summary>The Registry module's servers and their secrets, asked for by message.</summary>
public sealed class RegistryClient(IWolverineRuntime runtime) {
    /// <summary>Every registered server.</summary>
    public async ValueTask<IReadOnlyList<McpServerInfo>> ListAsync(CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<McpServerList>(new ListServers(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>The server's configured OAuth client secret, if any.</summary>
    public ValueTask<string?> GetClientSecretAsync(Guid serverId, CancellationToken cancellationToken) =>
        SecretAsync(serverId, ServerSecretKind.ClientSecret, cancellationToken);

    /// <summary>The server's API key, if any.</summary>
    public ValueTask<string?> GetApiKeyAsync(Guid serverId, CancellationToken cancellationToken) =>
        SecretAsync(serverId, ServerSecretKind.ApiKey, cancellationToken);

    private async ValueTask<string?> SecretAsync(Guid serverId, ServerSecretKind kind, CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<ServerSecret>(new GetServerSecret(serverId, kind), cancellationToken)
            .ConfigureAwait(false)).Value;
}

/// <summary>The Connections module's per-person access to servers, asked for by message.</summary>
public sealed class ConnectionsClient(IWolverineRuntime runtime) {
    /// <summary>The token to send the server on the person's behalf; <paramref name="rejected"/> is one the server just refused.</summary>
    public async ValueTask<UpstreamAccess> GetAccessAsync(string subject, McpServerInfo server, string? rejected, CancellationToken cancellationToken) =>
        await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<UpstreamAccess>(new GetUpstreamAccess(subject, server.Id, rejected), cancellationToken)
            .ConfigureAwait(false);

    /// <summary>The token Neti itself signs in to the server with; <paramref name="rejected"/> is one the server just refused.</summary>
    public async ValueTask<ServerAccess> GetServerAccessAsync(McpServerInfo server, string? rejected, CancellationToken cancellationToken) =>
        await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<ServerAccess>(new GetServerAccess(server.Id, server.Version, rejected), cancellationToken)
            .ConfigureAwait(false);

    /// <summary>Where the person connects their account to the server.</summary>
    public async ValueTask<Uri> ConnectUrlAsync(McpServerInfo server, CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<ConnectLink>(new GetConnectLink(server.Id), cancellationToken).ConfigureAwait(false)).Url;
}

/// <summary>The Auth module's AI client sign-ins, asked for by message.</summary>
public sealed class SignInsClient(IWolverineRuntime runtime) {
    /// <summary>Whether the person's AI client sign-in still counts.</summary>
    public async ValueTask<bool> IsCurrentAsync(string subject, string signIn, CancellationToken cancellationToken) =>
        (await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<SignInCurrent>(new IsClientSignInCurrent(subject, signIn), cancellationToken)
            .ConfigureAwait(false)).Current;
}

/// <summary>The PromptSecurity module's scanner, asked by message.</summary>
public sealed class ScannerClient(IWolverineRuntime runtime) {
    /// <summary>Scans content passing through the gateway.</summary>
    public async ValueTask<ScanVerdict> ScanAsync(ScanRequest request, CancellationToken cancellationToken) =>
        await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<ScanVerdict>(new ScanContent(request), cancellationToken).ConfigureAwait(false);
}

/// <summary>The Access module's people, groups, server access and permissions, asked for by message.</summary>
public sealed class AccessClient(IWolverineRuntime runtime) {
    private Wolverine.Runtime.MessageBus Bus => new(runtime);

    /// <summary>Names for identity-provider group IDs; empty when they can't be looked up.</summary>
    public async ValueTask<IReadOnlyDictionary<string, string>> GroupNamesAsync(IReadOnlyList<string> ids, CancellationToken cancellationToken) {
        try {
            return ids.Count == 0 ? new Dictionary<string, string>()
                : (await Bus.InvokeAsync<ProviderGroupNames>(new DescribeProviderGroups(null, ids), cancellationToken).ConfigureAwait(false)).Names;
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return new Dictionary<string, string>();
        }
    }

    /// <summary>Everyone who has signed in.</summary>
    public async ValueTask<IReadOnlyList<PersonInfo>> ListPeopleAsync(CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<People>(new ListPeople(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>The access groups.</summary>
    public async ValueTask<IReadOnlyList<AccessGroupInfo>> ListGroupsAsync(CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<AccessGroups>(new ListAccessGroups(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>Each server's access settings.</summary>
    public async ValueTask<IReadOnlyList<ServerAccessInfo>> ListServersAsync(CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<ServerAccessList>(new ListServerAccess(), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>The tools Neti has seen on a server.</summary>
    public async ValueTask<IReadOnlyList<ToolInfo>> ListToolsAsync(Guid serverId, CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<ServerTools>(new ListServerTools(serverId), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>What a person may do in Neti.</summary>
    public async ValueTask<PersonPermissions> ForAsync(string subject, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<PersonPermissions>(new GetPermissions(subject), cancellationToken).ConfigureAwait(false);
}

/// <summary>The Audit module's trail and export state, asked for by message.</summary>
public sealed class AuditClient(IWolverineRuntime runtime) {
    private const int Page = 200;

    private Wolverine.Runtime.MessageBus Bus => new(runtime);

    /// <summary>A page of the audit trail, newest first.</summary>
    public async ValueTask<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<AuditPage>(new QueryAudit(query), cancellationToken).ConfigureAwait(false);

    /// <summary>Every matching event, newest first, a page at a time.</summary>
    public async IAsyncEnumerable<AuditEntry> StreamAsync(AuditQuery query, [System.Runtime.CompilerServices.EnumeratorCancellation] CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        for (var skip = 0; ; skip += Page) {
            var page = await QueryAsync(query with { Skip = skip, Take = Page }, cancellationToken).ConfigureAwait(false);
            foreach (var entry in page.Entries) {
                yield return entry;
            }
            if (page.Entries.Count < Page) {
                yield break;
            }
        }
    }

    /// <summary>Each server's health over the last hour, as every node recorded it.</summary>
    public async ValueTask<IReadOnlyList<ServerCallHealth>> ServerHealthAsync(IReadOnlyList<string> servers, CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<ServerHealthReport>(new GetServerHealth(servers), cancellationToken).ConfigureAwait(false)).Items;

    /// <summary>Each destination's delivery state.</summary>
    public async ValueTask<IReadOnlyList<AuditExportState>> ListExportsAsync(CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<AuditExports>(new ListAuditExports(), cancellationToken).ConfigureAwait(false)).Items;
}

/// <summary>The PromptSecurity module's settings and detections, asked for by message.</summary>
public sealed class PromptSecurityClient(IWolverineRuntime runtime) {
    private Wolverine.Runtime.MessageBus Bus => new(runtime);

    /// <summary>The prompt security settings.</summary>
    public async ValueTask<PromptSecuritySettings> GetSettingsAsync(CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<PromptSecuritySettings>(new GetPromptSecuritySettings(), cancellationToken).ConfigureAwait(false);

    /// <summary>Totals since a time.</summary>
    public async ValueTask<DetectionSummary> GetSummaryAsync(DateTimeOffset since, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<DetectionSummary>(new GetDetectionSummary(since), cancellationToken).ConfigureAwait(false);

    /// <summary>A page of detections.</summary>
    public async ValueTask<DetectionPage> ListDetectionsAsync(DetectionQuery query, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<DetectionPage>(new ListDetections(query), cancellationToken).ConfigureAwait(false);

    /// <summary>This node's scanner health.</summary>
    public async ValueTask<ScannerHealth> HealthAsync(CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<ScannerHealth>(new GetScannerHealth(), cancellationToken).ConfigureAwait(false);
}
