namespace Neti.Host.Messaging;

internal static class NodeIdentity {
    public static string Id { get; } = $"{Environment.MachineName}-{Guid.NewGuid():N}";
}
