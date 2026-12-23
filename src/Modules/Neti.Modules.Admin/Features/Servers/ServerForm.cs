using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Admin.Features.Servers;

internal sealed class ServerForm {
    public string Name { get; set; } = "";

    public string? DisplayName { get; set; }

    /// <summary>The URL as typed; validated by the dialog before it closes.</summary>
    public string Address { get; set; } = "";

    public McpAuthMode AuthMode { get; set; } = McpAuthMode.None;

    public string? Issuer { get; set; }

    public string? ClientId { get; set; }

    /// <summary>Empty keeps the stored secret.</summary>
    public string? ClientSecret { get; set; }

    public bool RemoveClientSecret { get; set; }

    public bool HasClientSecret { get; set; }

    public string? Scopes { get; set; }

    public string? TokenEndpoint { get; set; }

    public string? Audience { get; set; }

    public string ApiKeyHeader { get; set; } = "Authorization";

    /// <summary>Empty keeps the stored key.</summary>
    public string? ApiKey { get; set; }

    public bool HasApiKey { get; set; }

    public Uri ParsedUrl => McpServerNames.TryParseUrl(Address, out var uri) ? uri! : throw new InvalidOperationException("Invalid URL.");

    public McpServerAuthSettings Auth => new(
        AuthMode, Issuer, ClientId, AuthMode == McpAuthMode.OAuth && RemoveClientSecret ? "" : string.IsNullOrEmpty(ClientSecret) ? null : ClientSecret, Scopes,
        ApiKeyHeader, string.IsNullOrEmpty(ApiKey) ? null : ApiKey, TokenEndpoint, Audience);
}

/// <summary>A new server's form as kept while the person signs in again, without its key or client secret.</summary>
internal sealed record ServerDraft(
    string Name, string? DisplayName, string Address, McpAuthMode AuthMode, string? Issuer, string? ClientId, string? Scopes, string ApiKeyHeader,
    string? TokenEndpoint, string? Audience, bool SecretDropped) {
    public static ServerDraft From(ServerForm form) => new(
        form.Name, form.DisplayName, form.Address, form.AuthMode, form.Issuer, form.ClientId, form.Scopes, form.ApiKeyHeader, form.TokenEndpoint, form.Audience,
        (form.AuthMode == McpAuthMode.ApiKey && !string.IsNullOrEmpty(form.ApiKey))
        || (form.AuthMode is McpAuthMode.OAuth or McpAuthMode.ClientCredentials && !string.IsNullOrEmpty(form.ClientSecret)));

    public ServerForm ToForm() => new() {
        Name = Name, DisplayName = DisplayName, Address = Address, AuthMode = AuthMode, Issuer = Issuer, ClientId = ClientId, Scopes = Scopes,
        ApiKeyHeader = ApiKeyHeader, TokenEndpoint = TokenEndpoint, Audience = Audience,
    };
}
