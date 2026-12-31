using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.Approvals.Contracts;

/// <summary>How approvers are told about a request.</summary>
public enum NotificationKind {
    /// <summary>Email through an SMTP server.</summary>
    Smtp,

    /// <summary>Email sent from a Microsoft 365 mailbox through Microsoft Graph.</summary>
    Graph,

    /// <summary>A signed JSON POST.</summary>
    Webhook,

    /// <summary>An Adaptive Card posted to a Microsoft Teams workflow.</summary>
    Teams,
}

/// <summary>What a channel is told about. Detections are blocked ones at MinSeverity or above.</summary>
public sealed record NotificationTopics(bool Approvals = true, bool Detections = false, Risk MinSeverity = Risk.High);

/// <summary>
/// A notification channel. Settings are the kind's non-secret values; the secret (SMTP password, Graph client secret,
/// webhook signing secret) is stored encrypted and never shown back.
/// </summary>
public sealed record NotificationChannelInfo(
    Guid Id, string Name, NotificationKind Kind, bool Enabled, IReadOnlyDictionary<string, string> Settings, bool HasSecret,
    DateTimeOffset? LastSentAt, string? LastError, NotificationTopics Topics);

/// <summary>Every channel. Replies <see cref="NotificationChannels"/>.</summary>
public sealed record ListNotificationChannels;

/// <summary>The channels.</summary>
public sealed record NotificationChannels(IReadOnlyList<NotificationChannelInfo> Items);

/// <summary>A channel to create or change. A null secret keeps the stored one; an empty one removes it.</summary>
public sealed record NotificationChannelDraft(
    string Name, NotificationKind Kind, bool Enabled, IReadOnlyDictionary<string, string> Settings, string? Secret, NotificationTopics Topics);

/// <summary>Create (Id null) or change a channel.</summary>
public sealed record SaveNotificationChannel(Guid? Id, NotificationChannelDraft Draft, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => Id is null ? "approval.channel.created" : "approval.channel.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}

/// <summary>Remove a channel.</summary>
public sealed record DeleteNotificationChannel(Guid Id, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.channel.deleted";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}

/// <summary>Send a test notification through a channel now. Replies <see cref="ApprovalResult"/>.</summary>
public sealed record TestNotificationChannel(Guid Id, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.channel.tested";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}
