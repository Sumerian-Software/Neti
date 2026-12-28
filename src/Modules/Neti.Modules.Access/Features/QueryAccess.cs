using Microsoft.EntityFrameworkCore;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Access;

internal sealed class AccessDirectory(IDbContextFactory<AccessDbContext> databases, AccessPolicy policy) : IAccessDirectory {
    public async ValueTask<IReadOnlyList<AccessGroupInfo>> ListGroupsAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var groups = await db.Groups.AsNoTracking().OrderBy(g => g.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return groups.Select(g => new AccessGroupInfo(g.Id, g.Name, g.Description, g.Subjects, AccessJson.Matches(g.Claims), g.UpdatedAt, g.UpdatedBy)).ToList();
        }
    }

    public async ValueTask<IReadOnlyList<PersonInfo>> ListPeopleAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        List<PersonRecord> people;
        await using (db.ConfigureAwait(false)) {
            people = await db.People.AsNoTracking().OrderBy(p => p.LastSignInAt == null).ThenByDescending(p => p.LastSignInAt).ThenBy(p => p.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
        }
        var result = new List<PersonInfo>(people.Count);
        foreach (var p in people) {
            var groups = await policy.GroupsOfAsync(p.Subject, cancellationToken).ConfigureAwait(false);
            result.Add(new PersonInfo(p.Subject, p.Name, p.Provider, AccessJson.Claims(p.Claims), p.FirstSeenAt, p.LastSignInAt, [.. groups]));
        }
        return result;
    }

    public async ValueTask<IReadOnlyList<ServerAccessInfo>> ListServersAsync(CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var servers = await db.Servers.AsNoTracking().ToListAsync(cancellationToken).ConfigureAwait(false);
            return servers.Select(s => new ServerAccessInfo(s.ServerId, s.GroupIds,
                s.ToolMode == ToolModes.Allowlist ? ToolMode.Allowlist : ToolMode.AllowAll, s.Audience)).ToList();
        }
    }

    public async ValueTask<IReadOnlyList<ToolInfo>> ListToolsAsync(Guid serverId, CancellationToken cancellationToken) {
        var db = await databases.CreateDbContextAsync(cancellationToken).ConfigureAwait(false);
        await using (db.ConfigureAwait(false)) {
            var allowlist = await db.Servers.AnyAsync(s => s.ServerId == serverId && s.ToolMode == ToolModes.Allowlist, cancellationToken).ConfigureAwait(false);
            var tools = await db.Tools.AsNoTracking().Where(t => t.ServerId == serverId).OrderBy(t => t.Name).ToListAsync(cancellationToken).ConfigureAwait(false);
            return tools.Select(t => new ToolInfo(t.Name, t.Description, t.RetiredAt is null && (t.Enabled ?? !allowlist), t.Enabled, t.FirstSeenAt,
                ToolOverrides.From(t), t.ServerTitle, t.ServerReadOnlyHint, t.ServerDestructiveHint)).ToList();
        }
    }
}
