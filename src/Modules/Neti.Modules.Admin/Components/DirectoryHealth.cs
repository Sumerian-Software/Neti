using Neti.Modules.Access.Contracts;
using Neti.Modules.Auth.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Admin;

/// <summary>Something wrong with a provider's access to Entra that affects how this Neti is set up.</summary>
internal sealed record DirectoryWarning(string Provider, string Text, bool SignInBroken);

/// <summary>Finds Entra permissions and secrets that need attention, leaving out optional permissions nothing here uses.</summary>
internal sealed class DirectoryHealth(IWolverineRuntime runtime) : PeerClient(runtime) {
    public async Task<IReadOnlyList<DirectoryWarning>> WarningsAsync() {
        var providers = (await AskAsync<SignInProviderList>(new ListSignInProviders(), CancellationToken.None).ConfigureAwait(false)).Items
            .Where(p => p.HasDirectory).ToList();
        if (providers.Count == 0) {
            return [];
        }
        var groups = (await AskAsync<AccessGroups>(new ListAccessGroups(), CancellationToken.None).ConfigureAwait(false)).Items;
        var roles = (await AskAsync<Roles>(new ListRoles(), CancellationToken.None).ConfigureAwait(false)).Items;
        var owners = await AskAsync<OwnerRules>(new GetOwnerRules(), CancellationToken.None).ConfigureAwait(false);
        var imports = (await AskAsync<PeopleImports>(new ListPeopleImports(), CancellationToken.None).ConfigureAwait(false)).Items;
        var rules = groups.SelectMany(g => g.Claims).Concat(roles.SelectMany(r => r.Claims)).Concat(owners.Claims)
            .Any(c => c.Claim == "groups" && Guid.TryParse(c.Value, out _));
        return [.. (await Task.WhenAll(providers.Select(p => CheckAsync(p,
            rules || p.Restrictions.Any(GroupNames.Applies), imports.Any(i => i.Provider == p.Name)))).ConfigureAwait(false)).OfType<DirectoryWarning>()];
    }

    private async Task<DirectoryWarning?> CheckAsync(SignInProviderInfo provider, bool usesGroups, bool imports) {
        DirectoryPermissions found;
        try {
            found = await AskAsync<DirectoryPermissions>(new CheckDirectoryPermissions(provider.Name, Recent: true), CancellationToken.None).ConfigureAwait(false);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
            return null;
        }
        if (found.SignInBroken) {
            return new(provider.Name, found.Problem!, true);
        }
        var noGroups = Missing(found, "GroupMember.Read.All") && (usesGroups || imports);
        var noPeople = imports && (noGroups || Missing(found, "User.Read.All"));
        return (noGroups, noPeople) switch {
            (true, true) => new(provider.Name, $"Neti can't sync people or read group names from {provider.DisplayName}. Permissions are missing in Entra.", false),
            (true, _) => new(provider.Name, $"Neti can't read group names from {provider.DisplayName}, so it shows IDs. A permission is missing in Entra.", false),
            (_, true) => new(provider.Name, $"Neti can't sync people from {provider.DisplayName}. A permission is missing in Entra.", false),
            _ => null,
        };
    }

    private static bool Missing(DirectoryPermissions found, string name) => found.Items.Any(p => p.Name == name && p.Granted == false);
}
