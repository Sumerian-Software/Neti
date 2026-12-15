using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Admin.Components;

internal sealed class ServerForm {
    public string Name { get; set; } = "";

    public string? DisplayName { get; set; }

    /// <summary>The URL as typed; validated by the dialog before it closes.</summary>
    public string Address { get; set; } = "";

    public Uri ParsedUrl => McpServerNames.TryParseUrl(Address, out var uri) ? uri! : throw new InvalidOperationException("Invalid URL.");
}
