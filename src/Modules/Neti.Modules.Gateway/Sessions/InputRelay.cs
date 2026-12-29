using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Channels;
using ModelContextProtocol;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;

namespace Neti.Modules.Gateway;

/// <summary>
/// Passes a server's question to the person (an input-required result, such as a confirmation prompt) on to their AI client, and the
/// answer back. The server's state travels with it, so no node has to remember the call.
/// </summary>
internal static class InputRelay {
    private const string MetaKey = "io.neti/inputRequired";
    private const string CapabilitiesKey = "io.modelcontextprotocol/clientCapabilities";
    private const string ResultType = "input_required";

    /// <summary>Keeps servers' questions apart from Neti's own.</summary>
    private const string KeyPrefix = "server-";

    /// <summary>Tells the server whether it may ask, whatever the AI client declared to Neti for itself.</summary>
    public static void Declare(JsonObject meta, bool canAsk) {
        meta.Remove(CapabilitiesKey);
        if (canAsk) {
            meta[CapabilitiesKey] = new JsonObject { ["elicitation"] = new JsonObject { ["form"] = new JsonObject() } };
        }
    }

    /// <summary>The answers in a repeated call that are for the server.</summary>
    public static IDictionary<string, InputResponse>? Answers(CallToolRequestParams request) {
        var answers = request.InputResponses?.Where(r => r.Key.StartsWith(KeyPrefix, StringComparison.Ordinal))
            .ToDictionary(r => r.Key[KeyPrefix.Length..], r => r.Value, StringComparer.Ordinal);
        return answers is { Count: > 0 } ? answers : null;
    }

    /// <summary>What the server asked for instead of answering, if it did.</summary>
    public static InputRequiredResult? Asked(CallToolResult result) {
        if (result.Meta?[MetaKey] is not { } asked) {
            return null;
        }
        try {
            return asked.Deserialize<InputRequiredResult>(McpJsonUtilities.DefaultOptions);
        } catch (JsonException) {
            return new InputRequiredResult();
        }
    }

    /// <summary>The question to put to the person, naming the server that asks; null when it asks for anything but a form.</summary>
    public static InputRequiredException? Question(string server, InputRequiredResult asked) {
        if (asked.InputRequests is not { Count: > 0 } requests) {
            return null;
        }
        var relayed = new Dictionary<string, InputRequest>(StringComparer.Ordinal);
        foreach (var (key, request) in requests) {
            if (request.ElicitationParams is not { Url: null } form) {
                return null;
            }
            form.Message = $"{server} asks:\n\n{form.Message}";
            relayed[KeyPrefix + key] = InputRequest.ForElicitation(form);
        }
        return new InputRequiredException(relayed, asked.RequestState);
    }

    /// <summary>Hands input-required results to Neti; the SDK's client would otherwise try to answer them itself.</summary>
    internal sealed class Transport(IClientTransport inner) : IClientTransport {
        public string Name => inner.Name;

        public async Task<ITransport> ConnectAsync(CancellationToken cancellationToken = default) =>
            new Session(await inner.ConnectAsync(cancellationToken).ConfigureAwait(false));
    }

    private sealed class Session(ITransport inner) : ITransport {
        public string? SessionId => inner.SessionId;

        public ChannelReader<JsonRpcMessage> MessageReader { get; } = new Reader(inner.MessageReader);

        public Task SendMessageAsync(JsonRpcMessage message, CancellationToken cancellationToken = default) =>
            inner.SendMessageAsync(message, cancellationToken);

        public ValueTask DisposeAsync() => inner.DisposeAsync();
    }

    private sealed class Reader(ChannelReader<JsonRpcMessage> inner) : ChannelReader<JsonRpcMessage> {
        public override Task Completion => inner.Completion;

        public override ValueTask<bool> WaitToReadAsync(CancellationToken cancellationToken = default) => inner.WaitToReadAsync(cancellationToken);

        public override bool TryRead(out JsonRpcMessage item) {
            if (!inner.TryRead(out item!)) {
                return false;
            }
            if (item is JsonRpcResponse { Result: JsonObject result } response
                && result["resultType"] is JsonValue type && type.TryGetValue<string>(out var name) && name == ResultType) {
                item = new JsonRpcResponse {
                    Id = response.Id,
                    Context = response.Context,
                    Result = new JsonObject {
                        ["resultType"] = "complete",
                        ["content"] = new JsonArray(),
                        ["_meta"] = new JsonObject { [MetaKey] = result.DeepClone() },
                    },
                };
            }
            return true;
        }
    }
}
