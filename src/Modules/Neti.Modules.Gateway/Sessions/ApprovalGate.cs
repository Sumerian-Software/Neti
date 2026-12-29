using System.Security.Claims;
using System.Text.Json;
using ModelContextProtocol;
using ModelContextProtocol.Protocol;
using ModelContextProtocol.Server;
using Neti.Abstractions.Security;
using Neti.Modules.Approvals.Contracts;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Gateway;

/// <summary>
/// Holds high-impact tool calls until they're confirmed or approved: the requester confirms with a button in their AI
/// client (or on a confirm page when the client can't show one); a second person approves in Neti while the call waits a
/// few minutes, after which the AI is told to retry the same call once it's approved.
/// </summary>
internal static class ApprovalGate {
    private static readonly TimeSpan ProgressEvery = TimeSpan.FromSeconds(15);
    private static readonly string[] RiskKeys = ["io.neti/risk", "risk", "impact", "riskLevel"];
    private static readonly string[] ClientKeys = ["io.neti/clientArgument", "clientArgument", "tenantArgument"];
    private static readonly string[] OperationKeys = ["io.neti/operationArgument", "operationArgument"];
    private const int SummaryLength = 300;
    private const int UntrackedHoldSeconds = 45;

    /// <summary>Null when the call may run now; otherwise the answer to send instead of running it.</summary>
    public static async Task<CallToolResult?> CheckAsync(
        ApprovalsClient approvals, ApprovalWaiters waiters, AccessRules policy, McpServerInfo info, Backend backend, CallToolRequestParams forwarded,
        CallToolRequestParams request, ClaimsPrincipal? user, string? clientName, McpServer client, CancellationToken cancellationToken) {
        var subject = user?.FindFirst(NetiClaims.Subject)?.Value;
        var hints = await HintsAsync(policy, info, backend, forwarded.Name, cancellationToken).ConfigureAwait(false);
        var groups = await policy.GroupsAsync(subject, cancellationToken).ConfigureAwait(false);
        var arguments = JsonSerializer.Serialize(forwarded.Arguments ?? new Dictionary<string, JsonElement>());
        var check = await approvals.CheckAsync(new CheckToolCall(info.Id, info.Name, forwarded.Name, subject, user?.FindFirst(NetiClaims.Name)?.Value,
            clientName, hints, arguments, CanAskReason: CanAskForm(client), GroupIds: groups), cancellationToken).ConfigureAwait(false);
        var requested = ToolLabels.Label(request.Name, check.Operation);
        if (check.Operation is not null) {
            ToolCallAudit.Target(requested);
        }
        var why = check.Reasons.Count > 0 ? string.Join("; ", check.Reasons) : "it could have wide impact";
        switch (check.Verdict) {
            case ToolCallVerdict.Run:
                if (check.ApprovalId is { } used) {
                    ToolCallAudit.Approved(used);
                }
                return null;
            case ToolCallVerdict.Confirm when check.ApprovalId is { } id && subject is not null:
                return await ConfirmAsync(approvals, client, request, requested, id, subject, check.Risk, why, Summary(arguments), check.Link!, cancellationToken).ConfigureAwait(false);
            case ToolCallVerdict.AwaitApproval when check.ApprovalId is { } id:
                if (subject is not null) {
                    await AskReasonAsync(approvals, request, requested, check.AskReason, id, subject, why).ConfigureAwait(false);
                }
                return await AwaitAsync(approvals, waiters, client, id, requested, why, check, request.ProgressToken, cancellationToken).ConfigureAwait(false);
            default:
                ToolCallAudit.Deny(check.ApprovalId is null ? "approval_refused" : "approval_denied");
                return ConnectTools.Error($"\"{requested}\" was not run: {check.Link ?? "it needs approval"}. "
                    + "Don't retry it unchanged; ask the approver, or change what the call does.");
        }
    }

    private static async Task<CallToolResult?> ConfirmAsync(
        ApprovalsClient approvals, McpServer client, CallToolRequestParams request, string requested, Guid id, string subject, RiskLevel risk, string why, string summary, string link,
        CancellationToken ct) {
        var warning = risk == RiskLevel.High ? "High risk. " : "";
        if (CanAskForm(client)) {
            var question = $"confirm-{id:N}";
            var answer = Answer(request, question) ?? throw Ask(question, new ElicitRequestParams {
                Message = $"{warning}Neti needs you to confirm \"{requested}\" before it runs, because {why}.\n\n"
                    + $"Summary of the arguments (the full arguments are at {link}):\n{summary}\n\n"
                    + "Accept to run it once with exactly those arguments; decline to cancel it.",
                RequestedSchema = new ElicitRequestParams.RequestSchema {
                    Properties = new Dictionary<string, ElicitRequestParams.PrimitiveSchemaDefinition> {
                        ["confirm"] = new ElicitRequestParams.BooleanSchema {
                            Title = "Run it once", Description = $"Untick to cancel \"{requested}\" instead.", Default = true,
                        },
                    },
                },
            });
            if (answer.Action == "decline" || (answer.IsAccepted && answer.Content?.TryGetValue("confirm", out var choice) == true && choice.ValueKind == JsonValueKind.False)) {
                await approvals.ConfirmAsync(id, subject, false, ct).ConfigureAwait(false);
                ToolCallAudit.Deny("approval_cancelled");
                return ConnectTools.Error($"You cancelled \"{requested}\", so it was not run.");
            }
            if (!answer.IsAccepted) {
                ToolCallAudit.Deny("approval_pending");
                return ConnectTools.Error($"\"{requested}\" is still waiting for your confirmation and was not run. "
                    + $"Confirm it at {link}, or run the same call again to be asked again.");
            }
            await approvals.ConfirmAsync(id, subject, true, ct).ConfigureAwait(false);
            return await UseAsync(approvals, id, requested, ct).ConfigureAwait(false);
        }
        ToolCallAudit.Deny("approval_pending");
        if (client.ClientCapabilities?.Elicitation?.Url is not null) {
            throw new UrlElicitationRequiredException($"Confirm \"{requested}\" in Neti, then run it again.", [
                new ElicitRequestParams {
                    Mode = "url",
                    ElicitationId = id.ToString("N"),
                    Url = link,
                    Message = $"{warning}Neti needs you to confirm \"{requested}\" because {why}.",
                },
            ]);
        }
        return ConnectTools.Error($"\"{requested}\" needs your confirmation first, because {why}. "
            + $"Open this link to confirm it, then run exactly the same call again: {link}");
    }

    internal static bool CanAskForm(McpServer client) =>
        client.IsMrtrSupported && client.ClientCapabilities?.Elicitation is { } elicitation && (elicitation.Form is not null || elicitation.Url is null);

    /// <summary>Ends this attempt with a question; the client puts it to the person and repeats the call with their answer.</summary>
    private static InputRequiredException Ask(string question, ElicitRequestParams form) {
        ToolCallAudit.Deny("approval_pending");
        return new InputRequiredException(new Dictionary<string, InputRequest> { [question] = InputRequest.ForElicitation(form) });
    }

    private static ElicitResult? Answer(CallToolRequestParams request, string question) {
        if (request.InputResponses?.TryGetValue(question, out var response) != true) {
            return null;
        }
        try {
            return response!.Deserialize(InputResponse.ElicitResultJsonTypeInfo);
        } catch (JsonException) {
            return null;
        }
    }

    private static async Task AskReasonAsync(
        ApprovalsClient approvals, CallToolRequestParams request, string requested, bool ask, Guid id, string subject, string why) {
        var question = $"reason-{id:N}";
        if (Answer(request, question) is not { } answer) {
            if (!ask) {
                return;
            }
            throw Ask(question, new ElicitRequestParams {
                Message = $"\"{requested}\" needs an approver's OK because {why}. Tell them why you need it, if you like; they see it with the request.",
                RequestedSchema = new ElicitRequestParams.RequestSchema {
                    Properties = new Dictionary<string, ElicitRequestParams.PrimitiveSchemaDefinition> {
                        ["reason"] = new ElicitRequestParams.StringSchema {
                            Title = "Why you need it (optional)", Description = "For example the ticket, or who asked for it.", MaxLength = 500,
                        },
                    },
                },
            });
        }
        var reason = answer.IsAccepted && answer.Content?.TryGetValue("reason", out var value) == true && value.ValueKind == JsonValueKind.String
            ? value.GetString() : null;
        await approvals.SubmitReasonAsync(id, subject, reason, CancellationToken.None).ConfigureAwait(false);
    }

    private static async Task<CallToolResult?> AwaitAsync(
        ApprovalsClient approvals, ApprovalWaiters waiters, McpServer client, Guid id, string requested, string why, ToolCallCheck check,
        ProgressToken? progress, CancellationToken ct) {
        var decision = waiters.WaitAsync(id);
        var current = await approvals.GetAsync(id, ct).ConfigureAwait(false);
        var state = current?.State ?? ApprovalState.Expired;
        // Without a progress token nothing keeps the client's own request timeout (often 60 s) from firing first.
        var holdSeconds = progress is null ? Math.Min(check.HoldSeconds, UntrackedHoldSeconds) : check.HoldSeconds;
        if (state == ApprovalState.Pending && holdSeconds > 0) {
            var until = DateTimeOffset.UtcNow.AddSeconds(holdSeconds);
            var step = 0;
            while (state == ApprovalState.Pending && DateTimeOffset.UtcNow < until) {
                if (progress is { } token) {
                    await client.NotifyProgressAsync(token, new ProgressNotificationValue {
                        Progress = ++step, Message = $"Waiting for an approver to approve \"{requested}\"…",
                    }, null, ct).ConfigureAwait(false);
                }
                var wait = until - DateTimeOffset.UtcNow < ProgressEvery ? until - DateTimeOffset.UtcNow : ProgressEvery;
                if (wait > TimeSpan.Zero && await Task.WhenAny(decision, Task.Delay(wait, ct)).ConfigureAwait(false) == decision) {
                    state = await decision.ConfigureAwait(false);
                }
            }
        }
        switch (state) {
            case ApprovalState.Approved:
                return await UseAsync(approvals, id, requested, ct).ConfigureAwait(false);
            case ApprovalState.Denied:
                ToolCallAudit.Deny("approval_denied");
                var denied = await approvals.GetAsync(id, ct).ConfigureAwait(false);
                return ConnectTools.Error($"{denied?.DecidedByName ?? "An approver"} denied \"{requested}\""
                    + (denied?.DecidedAt is { } at ? $" at {at.UtcDateTime:yyyy-MM-dd HH:mm} UTC" : "") + ", so it was not run."
                    + (denied?.Comment is { } comment ? $" Their note: {comment}" : ""));
            case ApprovalState.Pending:
                ToolCallAudit.Deny("approval_pending");
                return ConnectTools.Error($"\"{requested}\" needs an approver's OK because {why}, and nobody has decided yet. "
                    + (check.NotifiedChannels > 0
                        ? "Approvers have been notified. "
                        : $"Nobody was notified automatically: ask an approver to review it at {check.Link}. ")
                    + (check.StatusLink is null ? "" : $"Follow the request at {check.StatusLink}. ")
                    + $"Once it's approved, run exactly the same call again and it runs; if it's denied, running it again says why. "
                    + $"The request stays open until {check.ExpiresAt?.UtcDateTime:yyyy-MM-dd HH:mm} UTC.");
            case ApprovalState.Withdrawn:
                ToolCallAudit.Deny("approval_withdrawn");
                return ConnectTools.Error($"You withdrew the approval request for \"{requested}\", so it was not run.");
            case ApprovalState.Revoked:
                ToolCallAudit.Deny("approval_revoked");
                return ConnectTools.Error($"An approver revoked the approval for \"{requested}\", so it was not run.");
            default:
                ToolCallAudit.Deny("approval_expired");
                return ConnectTools.Error($"The approval request for \"{requested}\" expired, so it was not run. Run it again to ask again.");
        }
    }

    private static async Task<CallToolResult?> UseAsync(ApprovalsClient approvals, Guid id, string requested, CancellationToken ct) {
        var used = await approvals.UseAsync(id, ct).ConfigureAwait(false);
        if (!used.Succeeded) {
            ToolCallAudit.Deny("approval_unusable");
            return ConnectTools.Error($"\"{requested}\" was not run: {used.Error}");
        }
        ToolCallAudit.Approved(id);
        return null;
    }

    private static async Task<ToolRiskHints> HintsAsync(AccessRules policy, McpServerInfo info, Backend backend, string tool, CancellationToken ct) {
        Tool? definition = null;
        try {
            definition = (await backend.ListToolsAsync(ct).ConfigureAwait(false)).FirstOrDefault(t => t.Name == tool);
        } catch (Exception ex) when (ex is not OperationCanceledException) {
        }
        var changed = await policy.OverrideAsync(info.Id, tool, ct).ConfigureAwait(false);
        return new ToolRiskHints(
            changed.ReadOnlyHint ?? definition?.Annotations?.ReadOnlyHint,
            changed.DestructiveHint ?? definition?.Annotations?.DestructiveHint,
            definition?.Annotations?.OpenWorldHint,
            MetaText(definition, RiskKeys),
            MetaText(definition, ClientKeys),
            changed.OperationArgument ?? MetaText(definition, OperationKeys));
    }

    private static string? MetaText(Tool? definition, string[] keys) {
        if (definition?.Meta is not { } meta) {
            return null;
        }
        foreach (var key in keys) {
            if (meta.TryGetPropertyValue(key, out var node) && node?.GetValueKind() == JsonValueKind.String) {
                return node.GetValue<string>();
            }
        }
        return null;
    }

    private static string Summary(string arguments) {
        try {
            using var document = JsonDocument.Parse(arguments);
            var lines = document.RootElement.ValueKind == JsonValueKind.Object
                ? document.RootElement.EnumerateObject().Select(p => $"{p.Name}: {Describe(p.Value)}")
                : [document.RootElement.GetRawText()];
            var text = string.Join("\n", lines);
            return text.Length <= SummaryLength ? text : text[..SummaryLength] + "…";
        } catch (JsonException) {
            return arguments.Length <= SummaryLength ? arguments : arguments[..SummaryLength] + "…";
        }
    }

    private static string Describe(JsonElement value) => value.ValueKind switch {
        JsonValueKind.Array => $"{value.GetArrayLength()} items",
        JsonValueKind.String when value.GetString() is { } text && text.Count(c => c == ',') >= 9 =>
            $"{text.Count(c => c == ',') + 1} items ({text[..Math.Min(text.Length, 60)]}…)",
        JsonValueKind.String => value.GetString()!.Length > 120 ? value.GetString()![..120] + "…" : value.GetString()!,
        _ => value.GetRawText().Length > 120 ? value.GetRawText()[..120] + "…" : value.GetRawText(),
    };
}
