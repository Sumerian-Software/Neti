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

    public string ApiKeyHeader { get; set; } = "Authorization";

    /// <summary>Empty keeps the stored key.</summary>
    public string? ApiKey { get; set; }

    public bool HasApiKey { get; set; }

    public Uri ParsedUrl => McpServerNames.TryParseUrl(Address, out var uri) ? uri! : throw new InvalidOperationException("Invalid URL.");

    public McpServerAuthSettings Auth => new(
        AuthMode, Issuer, ClientId, RemoveClientSecret ? "" : string.IsNullOrEmpty(ClientSecret) ? null : ClientSecret, Scopes,
        ApiKeyHeader, string.IsNullOrEmpty(ApiKey) ? null : ApiKey);
}
