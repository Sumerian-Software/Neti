using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>
/// Finds which Microsoft Graph application permissions a provider's app registration holds, by trying them. Neti never grants
/// itself any. Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed class EntraPermissions {
    /// <summary>The state sent to Microsoft's consent page and back; it only says where to return, so it isn't a secret.</summary>
    internal const string ConsentState = "neti.admin-consent";

    internal const string PagePath = "/admin/identity/connection";

    // Microsoft's published IDs for these application permissions: https://learn.microsoft.com/graph/permissions-reference
    private static readonly DirectoryPermissionInfo Groups = new("GroupMember.Read.All", "98830695-27a2-44f7-8c18-0c3ebc9698f6",
        "Show and pick groups by name", null);

    private static readonly DirectoryPermissionInfo Users = new("User.Read.All", "df021288-bdef-4463-88db-98f22de89214",
        "Import people before they sign in, together with GroupMember.Read.All", null);

    private static readonly TimeSpan KeepAnswer = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan KeepProblem = TimeSpan.FromMinutes(1);
    private readonly IHttpClientFactory _http;
    private readonly ProviderRegistry _providers;
    private readonly EntraGroupNames _names;
    private readonly AuthOptions _auth;
    private readonly TimeProvider _time;
    private readonly ConcurrentDictionary<string, (ProviderOptions Options, DirectoryPermissions Result, DateTimeOffset Until)> _recent = new(StringComparer.Ordinal);

    internal EntraPermissions(IHttpClientFactory http, ProviderRegistry providers, EntraGroupNames names, AuthOptions auth, TimeProvider time) {
        _http = http;
        _providers = providers;
        _names = names;
        _auth = auth;
        _time = time;
    }

    internal async Task<DirectoryPermissions> CheckAsync(string name, bool recent, CancellationToken cancellationToken) {
        if (_providers.FindForTest(name) is not { } provider || !EntraGroupNames.Supports(provider)) {
            return new([], null, null, null, "This isn't an Entra sign-in provider with a client secret.");
        }
        // Changed settings arrive as new options, so an answer about the old ones isn't reused.
        if (recent && _recent.TryGetValue(name, out var known) && ReferenceEquals(known.Options, provider.Options) && known.Until > _time.GetUtcNow()) {
            return known.Result;
        }
        var result = await AskAsync(provider, cancellationToken).ConfigureAwait(false);
        _recent[name] = (provider.Options!, result, _time.GetUtcNow() + (result.Problem is null ? KeepAnswer : KeepProblem));
        return result;
    }

    private async Task<DirectoryPermissions> AskAsync(IdentityProvider provider, CancellationToken cancellationToken) {
        var tenant = EntraGroupNames.Tenant(provider)!;
        var clientId = provider.Options!.ClientId;
        try {
            if (await _names.TokenAsync(provider, cancellationToken, renew: true).ConfigureAwait(false) is null) {
                var refusal = _names.Refusal(provider);
                var nobody = $"so nobody can sign in with {provider.DisplayName}.";
                return new([], tenant, clientId, null, refusal?.Fault switch {
                    SignInFault.SecretExpired => $"The client secret has expired, {nobody}",
                    SignInFault.CredentialsWrong => $"Entra doesn't accept the client ID or secret, {nobody}",
                    SignInFault.TenantUnknown => $"Entra doesn't know the tenant ID, {nobody}",
                    SignInFault.AppDisabled => $"The app is switched off in Entra, {nobody}",
                    _ => $"Entra refused to let the app registration use Microsoft Graph{(refusal?.Code is { } code ? $" (AADSTS{code})" : "")}. Sign-in may be affected too; use Test sign-in to find out.",
                }, refusal?.Fault ?? SignInFault.None);
            }
            return new(await TryAllAsync(provider, cancellationToken).ConfigureAwait(false), tenant, clientId, ConsentUrl(provider, tenant), null);
        } catch (HttpRequestException) {
            return new([], tenant, clientId, null, "Microsoft didn't answer. Try again in a minute.");
        } catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) {
            return new([], tenant, clientId, null, "Microsoft didn't answer in time. Try again in a minute.");
        }
    }

    /// <summary>What to grant before people can be imported, naming only what is missing when Graph says.</summary>
    internal async Task<string> MissingAsync(IdentityProvider provider, CancellationToken cancellationToken) {
        var tried = await TryAllAsync(provider, cancellationToken).ConfigureAwait(false);
        var missing = tried.Where(p => p.Granted == false).Select(p => p.Name).ToList();
        if (missing.Count == 0) {
            missing = [.. tried.Select(p => p.Name)];
        }
        return $"To import people, give the app registration the Microsoft Graph application {(missing.Count == 1 ? "permission" : "permissions")} "
            + $"{string.Join(" and ", missing)}, and grant admin consent.";
    }

    private async Task<IReadOnlyList<DirectoryPermissionInfo>> TryAllAsync(IdentityProvider provider, CancellationToken cancellationToken) {
        using var client = _http.CreateClient(nameof(EntraGroupNames));
        return [
            Groups with { Granted = await TryAsync(provider, client, "groups?$top=1&$select=id", null, cancellationToken).ConfigureAwait(false) },
            // A lesser permission can list people but leaves this property out.
            Users with { Granted = await TryAsync(provider, client, "users?$top=1&$select=id,accountEnabled", "accountEnabled", cancellationToken).ConfigureAwait(false) },
        ];
    }

    private async Task<bool?> TryAsync(IdentityProvider provider, HttpClient client, string query, string? property, CancellationToken cancellationToken) {
        using var response = await _names.GetAsync(provider, client, new($"https://graph.microsoft.com/v1.0/{query}"), cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) {
            return false;
        }
        if (!response.IsSuccessStatusCode) {
            return null;
        }
        if (property is null) {
            return true;
        }
        var page = await response.Content.ReadFromJsonAsync<JsonElement>(cancellationToken).ConfigureAwait(false);
        return page.TryGetProperty("value", out var items) && items.EnumerateArray()
            .All(i => i.TryGetProperty(property, out var value) && value.ValueKind != JsonValueKind.Null);
    }

    private Uri ConsentUrl(IdentityProvider provider, string tenant) => new(
        $"https://login.microsoftonline.com/{Uri.EscapeDataString(tenant)}/v2.0/adminconsent?client_id={Uri.EscapeDataString(provider.Options!.ClientId)}"
        + $"&scope={Uri.EscapeDataString("https://graph.microsoft.com/.default")}&state={ConsentState}"
        + $"&redirect_uri={Uri.EscapeDataString(new Uri(_auth.IssuerUri, provider.CallbackPath.TrimStart('/')).ToString())}");
}
