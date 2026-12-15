using System.Diagnostics.CodeAnalysis;

namespace Neti.Abstractions.Messaging;

/// <summary>
/// A message every Neti node handles, not just one. With Redis configured it fans out to all
/// nodes through a Redis stream; without Redis it is handled in process.
/// </summary>
[SuppressMessage("Design", "CA1040:Avoid empty interfaces", Justification = "Marker used by Wolverine routing rules.")]
public interface IBroadcastMessage;
