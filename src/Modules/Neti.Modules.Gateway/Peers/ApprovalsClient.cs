using System.Collections.Concurrent;
using Neti.Modules.Approvals.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Gateway;

/// <summary>The Approvals module's checks and decisions, asked for by message.</summary>
public sealed class ApprovalsClient(IWolverineRuntime runtime) {
    private Wolverine.Runtime.MessageBus Bus => new(runtime);

    /// <summary>What to do with a tool call.</summary>
    public async ValueTask<ToolCallCheck> CheckAsync(CheckToolCall call, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<ToolCallCheck>(call, cancellationToken).ConfigureAwait(false);

    /// <summary>The requester's optional reason for a held call; approvers are notified after it.</summary>
    public async ValueTask<ApprovalResult> SubmitReasonAsync(Guid id, string subject, string? reason, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<ApprovalResult>(new SubmitApprovalReason(id, subject, reason), cancellationToken).ConfigureAwait(false);

    /// <summary>The requester confirms or cancels their call.</summary>
    public async ValueTask<ApprovalResult> ConfirmAsync(Guid id, string subject, bool confirm, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<ApprovalResult>(new ConfirmApproval(id, subject, confirm), cancellationToken).ConfigureAwait(false);

    /// <summary>Uses an approval for its call, once.</summary>
    public async ValueTask<ApprovalResult> UseAsync(Guid id, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<ApprovalResult>(new UseApproval(id), cancellationToken).ConfigureAwait(false);

    /// <summary>Gives back an approval whose call stopped to ask the person something, so the repeated call can use it.</summary>
    public async ValueTask<ApprovalResult> ReturnAsync(Guid id, CancellationToken cancellationToken) =>
        await Bus.InvokeAsync<ApprovalResult>(new ReturnApproval(id), cancellationToken).ConfigureAwait(false);

    /// <summary>One request.</summary>
    public async ValueTask<ApprovalInfo?> GetAsync(Guid id, CancellationToken cancellationToken) =>
        (await Bus.InvokeAsync<ApprovalDetail>(new GetApproval(id), cancellationToken).ConfigureAwait(false)).Approval;
}

/// <summary>Tool calls on this node waiting for an approver, woken when a decision is made on any node.</summary>
public sealed class ApprovalWaiters {
    private readonly ConcurrentDictionary<Guid, TaskCompletionSource<ApprovalState>> _waiting = new();

    internal Task<ApprovalState> WaitAsync(Guid id) =>
        _waiting.GetOrAdd(id, _ => new TaskCompletionSource<ApprovalState>(TaskCreationOptions.RunContinuationsAsynchronously)).Task;

    internal void Decided(Guid id, ApprovalState state) {
        if (state != ApprovalState.Pending && _waiting.TryRemove(id, out var source)) {
            source.TrySetResult(state);
        }
    }
}

/// <summary>Wakes this node's calls waiting on a request that was decided.</summary>
public static class GatewayApprovalDecidedHandler {
    /// <summary>Wolverine handler.</summary>
    public static void Handle(ApprovalDecided message, ApprovalWaiters waiters) {
        ArgumentNullException.ThrowIfNull(message);
        ArgumentNullException.ThrowIfNull(waiters);
        waiters.Decided(message.Id, message.State);
    }
}
