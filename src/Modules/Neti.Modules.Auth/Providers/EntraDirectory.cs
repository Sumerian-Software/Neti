using System.Net;
using System.Text.Json.Serialization;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>
/// Reads group members from Entra with Microsoft Graph, as the provider's own app registration. Public only so Wolverine's
/// generated handlers can take it.
/// </summary>
public sealed class EntraDirectory {
    public const string MissingPermission =
        "To import people, give the app registration the Microsoft Graph application permissions GroupMember.Read.All and User.Read.All, and grant admin consent.";

    private const int MaxPeople = 5000;
    private const string Graph = "https://graph.microsoft.com/v1.0/groups";
    private readonly IHttpClientFactory _http;
    private readonly ProviderRegistry _providers;
    private readonly EntraGroupNames _groups;

    internal EntraDirectory(IHttpClientFactory http, ProviderRegistry providers, EntraGroupNames groups) {
        _http = http;
        _providers = providers;
        _groups = groups;
    }

    internal IReadOnlyList<IdentityProvider> Providers => [.. _providers.All.Where(Supports)];

    // Only oid matches a Graph user id; Entra's sub is different for every app registration.
    private static bool Supports(IdentityProvider provider) => provider.SubjectClaim == "oid" && EntraGroupNames.Supports(provider);

    internal async Task<DirectoryMembers> ReadAsync(string name, IReadOnlyList<ProviderGroupMatch> groups, CancellationToken cancellationToken) {
        if (_providers.Find(name) is not { } provider || !Supports(provider)) {
            return Failed("People can't be imported from this sign-in provider.");
        }
        var found = new Dictionary<string, (GraphUser User, List<string> Groups)>(StringComparer.OrdinalIgnoreCase);
        try {
            var token = await _groups.TokenAsync(provider, cancellationToken).ConfigureAwait(false);
            if (token is null) {
                return Failed("Neti couldn't get a Microsoft Graph token with the app registration's secret.");
            }
            using var client = _http.CreateClient(nameof(EntraGroupNames));
            foreach (var group in groups) {
                if (!Guid.TryParse(group.Id, out var id)) {
                    return Failed($"{group.Name} doesn't have a valid Entra group ID.");
                }
                Uri? next = new($"{Graph}/{id}/members/microsoft.graph.user?$select=id,displayName,userPrincipalName,mail,accountEnabled,userType&$top=999&$count=true");
                while (next is not null) {
                    using var request = new HttpRequestMessage(HttpMethod.Get, next);
                    request.Headers.Authorization = new("Bearer", token);
                    request.Headers.Add("ConsistencyLevel", "eventual");
                    using var response = await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
                    if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) {
                        return Failed(MissingPermission);
                    }
                    if (response.StatusCode is HttpStatusCode.NotFound) {
                        return Failed($"{group.Name} is no longer in Entra. Take it off the list and try again.");
                    }
                    response.EnsureSuccessStatusCode();
                    var page = await response.Content.ReadFromJsonAsync<UserPage>(cancellationToken).ConfigureAwait(false);
                    foreach (var user in page?.Value ?? []) {
                        if (user.Id is null) {
                            continue;
                        }
                        if (user.UserPrincipalName is null || user.AccountEnabled is null) {
                            return Failed(MissingPermission);
                        }
                        if (!found.TryGetValue(user.Id, out var entry)) {
                            found[user.Id] = entry = (user, []);
                        }
                        entry.Groups.Add(id.ToString());
                    }
                    if (found.Count > MaxPeople) {
                        return Failed($"These groups have more than {MaxPeople} people. Pick smaller groups.");
                    }
                    next = page?.NextLink;
                    if (next is not null && (next.Scheme != Uri.UriSchemeHttps || next.Host != "graph.microsoft.com")) {
                        return Failed("Microsoft Graph sent an unexpected answer.");
                    }
                }
            }
        } catch (HttpRequestException) {
            return Failed("Microsoft Graph didn't answer. Try again in a minute.");
        } catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) {
            return Failed("Microsoft Graph didn't answer in time. Try again in a minute.");
        }
        var enabled = found.Values.Where(f => f.User.AccountEnabled == true).ToList();
        return new([.. enabled.Select(f => Member(provider, f.User, f.Groups)).OrderBy(m => m.Name, StringComparer.OrdinalIgnoreCase)],
            found.Count - enabled.Count, null);
    }

    private static DirectoryMember Member(IdentityProvider provider, GraphUser user, IEnumerable<string> groups) {
        // A guest's userPrincipalName is an #EXT# form of the address they sign in with.
        var signInName = user.UserType == "Guest" ? user.Mail ?? user.UserPrincipalName : user.UserPrincipalName;
        var claims = new List<DirectoryClaim>();
        if (provider.Options!.GroupClaims.Count == 0 || provider.Options.GroupClaims.Contains("groups")) {
            claims.AddRange(groups.Distinct().Select(g => new DirectoryClaim("groups", g)));
        }
        if ((provider.EmailClaim == "email" ? user.Mail : provider.EmailClaim == "preferred_username" ? signInName : null) is { Length: > 0 } email) {
            claims.Add(new(provider.EmailClaim, email));
        }
        return new($"{provider.Name}:{user.Id}", provider.NameClaim == "name" ? user.DisplayName ?? signInName : signInName, claims);
    }

    private static DirectoryMembers Failed(string problem) => new([], 0, problem);

    private sealed record UserPage(
        [property: JsonPropertyName("value")] IReadOnlyList<GraphUser>? Value, [property: JsonPropertyName("@odata.nextLink")] Uri? NextLink);

    private sealed record GraphUser(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("displayName")] string? DisplayName,
        [property: JsonPropertyName("userPrincipalName")] string? UserPrincipalName,
        [property: JsonPropertyName("mail")] string? Mail,
        [property: JsonPropertyName("accountEnabled")] bool? AccountEnabled,
        [property: JsonPropertyName("userType")] string? UserType);
}
