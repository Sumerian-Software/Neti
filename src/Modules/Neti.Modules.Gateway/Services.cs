using Neti.Modules.Gateway.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>Reads backend health on this node.</summary>
public interface IServerHealth {
    /// <summary>Every server something has called on this node, by name.</summary>
    IReadOnlyDictionary<string, ServerHealth> Snapshot();
}
