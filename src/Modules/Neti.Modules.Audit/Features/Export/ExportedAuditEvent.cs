using System.Text.Json.Serialization;

namespace Neti.Modules.Audit;

/// <summary>The shape every exporter ships. Field names are part of the contract with downstream consumers.</summary>
internal sealed record ExportedAuditEvent(
    [property: JsonPropertyName("log_type")] string LogType,
    [property: JsonPropertyName("id")] long Id,
    [property: JsonPropertyName("time")] DateTimeOffset Time,
    [property: JsonPropertyName("action")] string Action,
    [property: JsonPropertyName("outcome")] string Outcome,
    [property: JsonPropertyName("actor"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Actor,
    [property: JsonPropertyName("actor_name"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ActorName,
    [property: JsonPropertyName("client_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientId,
    [property: JsonPropertyName("target"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Target,
    [property: JsonPropertyName("reason"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? Reason,
    [property: JsonPropertyName("duration_ms"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] double? DurationMs,
    [property: JsonPropertyName("trace_id"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? TraceId,
    [property: JsonPropertyName("client_ip"), JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)] string? ClientIp) {
    public const string Type = "neti.audit";
}

[JsonSerializable(typeof(ExportedAuditEvent))]
[JsonSourceGenerationOptions(WriteIndented = false)]
internal sealed partial class AuditExportJsonContext : JsonSerializerContext;

/// <summary>
/// A destination. Throwing from <see cref="SendAsync"/> means nothing in the batch counts as delivered; returning a
/// warning means it was delivered, with something worth showing (e.g. records the receiver rejected for good).
/// </summary>
internal interface IAuditExporter : IAsyncDisposable {
    /// <summary>Where events go, for status displays: never includes secrets.</summary>
    string Destination { get; }

    Task<string?> SendAsync(IReadOnlyList<ExportedAuditEvent> batch, CancellationToken cancellationToken);
}
