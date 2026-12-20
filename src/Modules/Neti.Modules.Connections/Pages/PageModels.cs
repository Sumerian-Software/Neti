namespace Neti.Modules.Connections.Pages;

/// <summary>
/// One server on a person's connections page. <paramref name="ConnectHref"/> is set when it can be connected or
/// reconnected, <paramref name="DisconnectAction"/> when it's connected.
/// </summary>
public sealed record ConnectionRow(string Name, string Status, string? ConnectHref, string? DisconnectAction);
