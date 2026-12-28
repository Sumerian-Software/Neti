using System.Collections.Concurrent;
using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Display names for the group IDs an Entra provider sends, or why they can't be shown.</summary>
public sealed record GroupNameLookup(IReadOnlyDictionary<string, string> Names, string? Problem);

/// <summary>Why Entra wouldn't give the app registration a token. Code is Microsoft's AADSTS number, when it sent one.</summary>
internal sealed record TokenRefusal(SignInFault Fault, int? Code);

/// <summary>
/// Looks up Entra group names with Microsoft Graph as the provider's own app registration, using its client secret and the
/// application permission GroupMember.Read.All. Sign-in itself is untouched, so a missing permission only means IDs are shown.
/// Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed class EntraGroupNames {
    public const string MissingPermission =
        "To show group names, give the app registration the Microsoft Graph application permission GroupMember.Read.All and grant admin consent.";

    private const string Graph = "https://graph.microsoft.com/v1.0/groups";
    private static readonly TimeSpan NameLifetime = TimeSpan.FromHours(1);
    private static readonly TimeSpan RenewAfter = TimeSpan.FromSeconds(30);
    private readonly IHttpClientFactory _http;
    private readonly TimeProvider _time;
    private readonly ProviderRegistry _providers;
    private readonly ConcurrentDictionary<string, (string Token, DateTimeOffset Issued, DateTimeOffset Until)> _tokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, TokenRefusal> _refusals = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, (string Name, DateTimeOffset Until)> _names = new(StringComparer.OrdinalIgnoreCase);

    internal EntraGroupNames(IHttpClientFactory http, TimeProvider time, ProviderRegistry providers) {
        _http = http;
        _time = time;
        _providers = providers;
    }

    /// <summary>Names for group IDs from one provider, or from every Entra provider when none is named.</summary>
    public async Task<GroupNameLookup> DescribeAsync(string? provider, IReadOnlyCollection<string> ids, CancellationToken cancellationToken) {
        var candidates = Candidates(provider);
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? problem = null;
        foreach (var candidate in candidates) {
            var result = await LookupAsync(candidate, ids.Where(id => !names.ContainsKey(id)), cancellationToken).ConfigureAwait(false);
            foreach (var (id, name) in result.Names) {
                names[id] = name;
            }
            problem ??= result.Problem;
        }
        return new(names, names.Count == ids.Count ? null : problem);
    }

    /// <summary>Whether the provider is an Entra tenant with a client secret, so names can be looked up.</summary>
    internal static bool Supports(IdentityProvider provider) => Tenant(provider) is not null && !string.IsNullOrEmpty(provider.Options?.ClientSecret);

    internal async Task<GroupNameLookup> LookupAsync(IdentityProvider provider, IEnumerable<string> ids, CancellationToken cancellationToken) {
        if (Tenant(provider) is not { } tenant || provider.Options?.ClientSecret is not { Length: > 0 }) {
            return new(new Dictionary<string, string>(), null);
        }
        var now = _time.GetUtcNow();
        var wanted = ids.Where(id => Guid.TryParse(id, out _)).Select(id => Guid.Parse(id).ToString()).Distinct().ToList();
        var names = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var id in wanted) {
            if (_names.TryGetValue($"{tenant}|{id}", out var cached) && cached.Until > now) {
                names[id] = cached.Name;
            }
        }
        var missing = wanted.Where(id => !names.ContainsKey(id)).ToList();
        if (missing.Count == 0) {
            return new(names, null);
        }
        try {
            if (await TokenAsync(provider, cancellationToken).ConfigureAwait(false) is null) {
                return new(names, "Neti couldn't get a Microsoft Graph token with the app registration's secret, so group IDs are shown.");
            }
            using var client = _http.CreateClient(nameof(EntraGroupNames));
            foreach (var chunk in missing.Chunk(15)) {
                var filter = Uri.EscapeDataString($"id in ({string.Join(",", chunk.Select(id => $"'{id}'"))})");
                using var response = await GetAsync(provider, client, new($"{Graph}?$filter={filter}&$select=id,displayName"), cancellationToken).ConfigureAwait(false);
                if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) {
                    return new(names, MissingPermission);
                }
                if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.NotFound) {
                    continue;
                }
                response.EnsureSuccessStatusCode();
                var page = await response.Content.ReadFromJsonAsync<GroupPage>(cancellationToken).ConfigureAwait(false);
                foreach (var group in page?.Value ?? []) {
                    if (group.Id is { } id && group.DisplayName is { Length: > 0 } name) {
                        names[id] = name;
                        _names[$"{tenant}|{id}"] = (name, now + NameLifetime);
                    }
                }
            }
            return new(names, null);
        } catch (HttpRequestException) {
            return new(names, "Microsoft Graph didn't answer, so group IDs are shown.");
        } catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) {
            return new(names, "Microsoft Graph didn't answer in time, so group IDs are shown.");
        }
    }

    /// <summary>Groups whose names start with the text, from one Entra provider or every one that can look them up.</summary>
    public async Task<(IReadOnlyList<(string Id, string Name)> Groups, bool Available, string? Problem)> SearchAsync(string? text, string? only, CancellationToken cancellationToken) {
        var candidates = Candidates(only);
        if (candidates.Count == 0) {
            return ([], false, null);
        }
        if (text is null) {
            return ([], true, null);
        }
        var term = text.Trim();
        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        string? problem = null;
        foreach (var provider in candidates) {
            try {
                if (await TokenAsync(provider, cancellationToken).ConfigureAwait(false) is null) {
                    problem ??= "Neti couldn't get a Microsoft Graph token with the app registration's secret.";
                    continue;
                }
                using var client = _http.CreateClient(nameof(EntraGroupNames));
                var query = term.Length == 0 ? "$orderby=displayName"
                    : "$filter=" + Uri.EscapeDataString($"startswith(displayName,'{term.Replace("'", "''", StringComparison.Ordinal)}')");
                using var response = await GetAsync(provider, client, new($"{Graph}?{query}&$select=id,displayName&$top={ProviderGroupMatches.Most + 1}"),
                    cancellationToken).ConfigureAwait(false);
                if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized) {
                    problem ??= MissingPermission;
                    continue;
                }
                response.EnsureSuccessStatusCode();
                var page = await response.Content.ReadFromJsonAsync<GroupPage>(cancellationToken).ConfigureAwait(false);
                foreach (var group in page?.Value ?? []) {
                    if (group.Id is { } id && group.DisplayName is { Length: > 0 } name) {
                        found[id] = name;
                        _names[$"{Tenant(provider)}|{id}"] = (name, _time.GetUtcNow() + NameLifetime);
                    }
                }
            } catch (HttpRequestException) {
                problem ??= "Microsoft Graph didn't answer.";
            } catch (TaskCanceledException) when (!cancellationToken.IsCancellationRequested) {
                problem ??= "Microsoft Graph didn't answer in time.";
            }
        }
        return ([.. found.Select(f => (f.Key, f.Value)).OrderBy(f => f.Value, StringComparer.OrdinalIgnoreCase)], true, problem);
    }

    // A named provider counts even when switched off, so its rules can be set before anyone signs in with it.
    private List<IdentityProvider> Candidates(string? provider) =>
        provider is null ? [.. _providers.All.Where(Supports)] : _providers.FindForTest(provider) is { } one && Supports(one) ? [one] : [];

    internal static string? Tenant(IdentityProvider provider) {
        if (provider.Options?.Authority is not { } authority || !Uri.TryCreate(authority, UriKind.Absolute, out var uri)
            || !uri.Host.Equals("login.microsoftonline.com", StringComparison.OrdinalIgnoreCase)) {
            return null;
        }
        var tenant = uri.AbsolutePath.Trim('/').Split('/')[0];
        return tenant is "" or "common" or "organizations" or "consumers" ? null : tenant;
    }

    /// <summary>A Graph token for the provider's app registration, or null when Entra refuses one.</summary>
    internal async Task<string?> TokenAsync(IdentityProvider provider, CancellationToken cancellationToken, bool renew = false) =>
        Tenant(provider) is { } tenant && provider.Options?.ClientSecret is { Length: > 0 } secret
            ? await TokenAsync(tenant, provider.Options.ClientId, secret, renew, cancellationToken).ConfigureAwait(false) : null;

    /// <summary>A Graph answer. A refusal is tried once more with a new token, because a token keeps the permissions it was issued with.</summary>
    internal async Task<HttpResponseMessage> GetAsync(IdentityProvider provider, HttpClient client, Uri uri, CancellationToken cancellationToken) {
        var response = await SendAsync(renew: false).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.Forbidden or HttpStatusCode.Unauthorized
            && _tokens.TryGetValue(TokenKey(provider), out var used) && _time.GetUtcNow() - used.Issued > RenewAfter) {
            response.Dispose();
            response = await SendAsync(renew: true).ConfigureAwait(false);
        }
        return response;

        async Task<HttpResponseMessage> SendAsync(bool renew) {
            using var request = new HttpRequestMessage(HttpMethod.Get, uri);
            request.Headers.Authorization = new("Bearer", await TokenAsync(provider, cancellationToken, renew).ConfigureAwait(false));
            request.Headers.Add("ConsistencyLevel", "eventual");
            return await client.SendAsync(request, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Why Entra last refused a token, or null when it didn't.</summary>
    internal TokenRefusal? Refusal(IdentityProvider provider) => _refusals.GetValueOrDefault(TokenKey(provider));

    // Microsoft's AADSTS codes: https://learn.microsoft.com/entra/identity-platform/reference-error-codes
    private static async Task<TokenRefusal> ReadRefusalAsync(HttpResponseMessage response, CancellationToken cancellationToken) {
        try {
            var body = await response.Content.ReadFromJsonAsync<TokenError>(cancellationToken).ConfigureAwait(false);
            int? code = body?.Codes is [var first, ..] ? first : null;
            return new(code switch {
                7000222 => SignInFault.SecretExpired,
                7000215 or 700016 => SignInFault.CredentialsWrong,
                90002 => SignInFault.TenantUnknown,
                7000112 => SignInFault.AppDisabled,
                _ => SignInFault.None,
            }, code);
        } catch (JsonException) {
            return new(SignInFault.None, null);
        }
    }

    private static string TokenKey(IdentityProvider provider) => $"{Tenant(provider)}|{provider.Options?.ClientId}";

    private async Task<string?> TokenAsync(string tenant, string clientId, string secret, bool renew, CancellationToken cancellationToken) {
        var key = $"{tenant}|{clientId}";
        if (!renew && _tokens.TryGetValue(key, out var cached) && cached.Until > _time.GetUtcNow()) {
            return cached.Token;
        }
        using var client = _http.CreateClient(nameof(EntraGroupNames));
        using var form = new FormUrlEncodedContent(new Dictionary<string, string> {
            ["grant_type"] = "client_credentials",
            ["client_id"] = clientId,
            ["client_secret"] = secret,
            ["scope"] = "https://graph.microsoft.com/.default",
        });
        using var response = await client.PostAsync(new Uri($"https://login.microsoftonline.com/{Uri.EscapeDataString(tenant)}/oauth2/v2.0/token"), form,
            cancellationToken).ConfigureAwait(false);
        if (response.StatusCode is HttpStatusCode.BadRequest or HttpStatusCode.Unauthorized) {
            _refusals[key] = await ReadRefusalAsync(response, cancellationToken).ConfigureAwait(false);
            return null;
        }
        response.EnsureSuccessStatusCode();
        var token = await response.Content.ReadFromJsonAsync<TokenResponse>(cancellationToken).ConfigureAwait(false);
        _refusals.TryRemove(key, out _);
        if (token?.AccessToken is not { Length: > 0 } access) {
            return null;
        }
        _tokens[key] = (access, _time.GetUtcNow(), _time.GetUtcNow().AddSeconds(Math.Max(60, token.ExpiresIn - 300)));
        return access;
    }

    private sealed record TokenError([property: JsonPropertyName("error_codes")] IReadOnlyList<int>? Codes);

    private sealed record TokenResponse([property: JsonPropertyName("access_token")] string? AccessToken, [property: JsonPropertyName("expires_in")] int ExpiresIn);

    private sealed record GroupPage([property: JsonPropertyName("value")] IReadOnlyList<GroupItem>? Value);

    private sealed record GroupItem([property: JsonPropertyName("id")] string? Id, [property: JsonPropertyName("displayName")] string? DisplayName);
}
