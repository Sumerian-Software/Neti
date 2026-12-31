using System.Globalization;
using System.Net.Mail;
using System.Text.Json;
using System.Text.Json.Serialization;
using Neti.Modules.Approvals.Contracts;

namespace Neti.Modules.Approvals;

/// <summary>A validated channel ready to store. A null secret keeps the stored one; an empty one clears it.</summary>
internal sealed record ChannelPlan(
    string Name, NotificationKind Kind, bool Enabled, SortedDictionary<string, string> Settings, string? Secret, NotificationTopics Topics);

/// <summary>What saving a plan would change about a stored channel.</summary>
[Flags]
internal enum ChannelChange {
    None = 0,
    Display = 1,
    Delivery = 2,
    Secret = 4,
    HiddenUrl = 8,
}

/// <summary>Validation, storage and display of notification channels.</summary>
internal static class ChannelRules {
    public const string Host = "host";
    public const string Port = "port";
    public const string Security = "security";
    public const string Username = "username";
    public const string From = "from";
    public const string To = "to";
    public const string Tenant = "tenant";
    public const string ClientId = "clientId";
    public const string Sender = "sender";
    public const string Url = "url";

    private const int MaxRecipients = 50;

    private static readonly Dictionary<NotificationKind, string[]> Keys = new() {
        [NotificationKind.Smtp] = [Host, Port, Security, Username, From, To],
        [NotificationKind.Graph] = [Tenant, ClientId, Sender, To],
        [NotificationKind.Webhook] = [Url],
        [NotificationKind.Teams] = [Url],
    };

    public static string SecretContext(Guid id) => $"approvals.channel:{id}";

    public static string UrlContext(Guid id) => $"approvals.channel-url:{id}";

    public static string? Normalize(NotificationChannelDraft draft, ChannelRecord? existing, Neti.Abstractions.Security.ISecretProtector protector, out ChannelPlan plan) {
        var canProtect = protector.IsAvailable;
        plan = null!;
        if (string.IsNullOrWhiteSpace(draft.Name) || draft.Name.Trim().Length > 100) {
            return "Give the channel a name of up to 100 characters.";
        }
        if (!Enum.IsDefined(draft.Kind)) {
            return "Choose email (SMTP), Microsoft 365 email (Graph), webhook or Teams.";
        }
        if (draft.Topics is not { } topics || !(topics.Approvals || topics.Detections)) {
            return "Choose what the channel is told about: approvals, blocked detections or both.";
        }
        if (!Enum.IsDefined(topics.MinSeverity)) {
            return "Choose the lowest severity to alert on: Low, Medium, High or Critical.";
        }
        var allowed = Keys[draft.Kind];
        var settings = new SortedDictionary<string, string>(StringComparer.Ordinal);
        foreach (var (key, value) in draft.Settings ?? new Dictionary<string, string>()) {
            var name = allowed.FirstOrDefault(k => string.Equals(k, key, StringComparison.OrdinalIgnoreCase));
            if (name is null) {
                return $"\"{key}\" isn't a setting of a {draft.Kind} channel.";
            }
            if (value is null || value.Length > 2048 || value.Any(char.IsControl)) {
                return $"\"{name}\" must be up to 2048 characters on one line.";
            }
            if (value.Trim().Length > 0) {
                settings[name] = value.Trim();
            }
        }
        var secret = draft.Secret;
        if (secret is { Length: > 4096 }) {
            return "The secret is too long.";
        }
        var stored = existing is null ? null : Settings(existing, protector);
        if (draft.Kind == NotificationKind.Webhook && existing?.Kind == NotificationKind.Webhook && !settings.ContainsKey(Url)
            && stored!.TryGetValue(Url, out var keptUrl)) {
            settings[Url] = keptUrl;
        }
        // A stored secret only ever goes to the server it was entered for.
        var sameTarget = existing is not null && existing.Kind == draft.Kind && SameTarget(draft.Kind, stored!, settings);
        var storedSecret = existing?.Secret is not null && sameTarget;
        if (existing?.Secret is not null && !sameTarget && secret is null) {
            if (existing.Kind == draft.Kind && Retargeted(draft.Kind, settings) is { } retargeted) {
                return retargeted;
            }
            secret = "";
        }
        var hasSecret = secret is null ? storedSecret : secret.Length > 0;

        var error = draft.Kind switch {
            NotificationKind.Smtp => Smtp(settings, hasSecret),
            NotificationKind.Graph => Graph(settings, hasSecret),
            NotificationKind.Webhook => Webhook(settings, secret),
            _ => Teams(settings, draft.Secret, storedSecret, out secret),
        };
        if (error is not null) {
            return error;
        }
        if (secret is { Length: > 0 } && !canProtect) {
            return "Storing secrets needs Neti:Secrets:Keys to be configured.";
        }
        plan = new ChannelPlan(draft.Name.Trim(), draft.Kind, draft.Enabled, settings, secret, topics);
        return null;
    }

    private static bool SameTarget(NotificationKind kind, Dictionary<string, string> before, SortedDictionary<string, string> after) {
        string V(IReadOnlyDictionary<string, string> s, string key, string fallback = "") => s.TryGetValue(key, out var v) ? v : fallback;
        bool Same(string key, string fallback = "", StringComparison comparison = StringComparison.Ordinal) =>
            string.Equals(V(before, key, fallback), V(after, key, fallback), comparison);
        string? Address(IReadOnlyDictionary<string, string> s) => Target(V(s, Url)) is { } u ? u.GetLeftPart(UriPartial.Path) : null;
        return kind switch {
            NotificationKind.Smtp => Same(Host, comparison: StringComparison.OrdinalIgnoreCase) && Same(Port, "587")
                && Same(Security, "starttls", StringComparison.OrdinalIgnoreCase) && Same(Username),
            NotificationKind.Graph => Same(Tenant, comparison: StringComparison.OrdinalIgnoreCase)
                && Same(ClientId, comparison: StringComparison.OrdinalIgnoreCase),
            _ => Address(before) is { } a && a == Address(after),
        };
    }

    private static string? Retargeted(NotificationKind kind, SortedDictionary<string, string> settings) => kind switch {
        NotificationKind.Smtp when settings.ContainsKey(Username) => "The SMTP server or username changed, so enter the password again.",
        NotificationKind.Graph => "The tenant or application ID changed, so enter the client secret again.",
        NotificationKind.Webhook => "The webhook URL changed, so generate a new signing secret or choose not to sign.",
        _ => null,
    };

    private static string? Smtp(SortedDictionary<string, string> s, bool hasSecret) {
        if (!s.TryGetValue(Host, out var host) || Uri.CheckHostName(host) == UriHostNameType.Unknown) {
            return "Enter the SMTP server's host name.";
        }
        if (!s.TryGetValue(Port, out var port)) {
            s[Port] = "587";
        } else if (!int.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var p) || p is < 1 or > 65535) {
            return "The SMTP port must be a number from 1 to 65535.";
        }
        s[Security] = s.TryGetValue(Security, out var security) ? security.ToLowerInvariant() : "starttls";
        if (s[Security] is not ("starttls" or "tls" or "none")) {
            return "SMTP security must be starttls, tls or none.";
        }
        if (s.TryGetValue(Username, out var user)) {
            if (user.Length > 256) {
                return "The SMTP username is too long.";
            }
            if (!hasSecret) {
                return $"Enter the SMTP password for {user}.";
            }
            if (s[Security] == "none") {
                return "Signing in to the SMTP server needs starttls or tls, so the password isn't sent in the clear.";
            }
        } else if (hasSecret) {
            return "Enter the username the SMTP password belongs to.";
        }
        if (!s.TryGetValue(From, out var from) || !MailAddress.TryCreate(from, out _)) {
            return "Enter the address the email is sent from.";
        }
        return Recipients(s);
    }

    private static string? Graph(SortedDictionary<string, string> s, bool hasSecret) {
        if (!s.TryGetValue(Tenant, out var tenant)
            || !(Guid.TryParse(tenant, out _) || (Uri.CheckHostName(tenant) == UriHostNameType.Dns && tenant.Contains('.', StringComparison.Ordinal)))) {
            return "Enter the Microsoft 365 tenant ID or its domain, e.g. contoso.onmicrosoft.com.";
        }
        if (!s.TryGetValue(ClientId, out var client) || !Guid.TryParse(client, out _)) {
            return "Enter the app registration's application (client) ID.";
        }
        if (!s.TryGetValue(Sender, out var sender) || !MailAddress.TryCreate(sender, out _)) {
            return "Enter the mailbox that sends the email; the app needs the Mail.Send application permission for it.";
        }
        if (!hasSecret) {
            return "Enter the app registration's client secret.";
        }
        return Recipients(s);
    }

    private static string? Webhook(SortedDictionary<string, string> s, string? secret) {
        if (!s.TryGetValue(Url, out var url) || Target(url) is null) {
            return "The webhook URL must be an https address (http only on this machine) without credentials or a fragment.";
        }
        if (secret is { Length: > 0 } && secret.Length is < 16 or > 256) {
            return "The signing secret must be 16-256 characters.";
        }
        return null;
    }

    // A workflow URL's query carries its sig= key, so it is stored encrypted as the secret and only the path is shown.
    private static string? Teams(SortedDictionary<string, string> s, string? draftSecret, bool storedSecret, out string? secret) {
        secret = null;
        if (draftSecret is { Length: > 0 }) {
            return "Teams channels have no separate secret; paste the full workflow URL instead.";
        }
        if (!s.TryGetValue(Url, out var raw) || Target(raw) is not { } url || url.Scheme != Uri.UriSchemeHttps) {
            return "Paste the https URL of a Teams workflow that starts \"When a Teams webhook request is received\".";
        }
        s[Url] = url.GetLeftPart(UriPartial.Path);
        if (url.Query.Length > 1) {
            secret = url.Query[1..];
            return null;
        }
        return storedSecret ? null : "Paste the full workflow URL, including its sig= parameter. A changed URL always needs it.";
    }

    private static string? Recipients(SortedDictionary<string, string> s) {
        var to = s.TryGetValue(To, out var list) ? Addresses(list) : [];
        if (to.Count is 0 or > MaxRecipients || to.Any(a => !MailAddress.TryCreate(a, out _))) {
            return $"Enter 1-{MaxRecipients} recipient addresses, separated by commas.";
        }
        s[To] = string.Join(", ", to);
        return null;
    }

    public static List<string> Addresses(string list) =>
        [.. list.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.OrdinalIgnoreCase)];

    public static Uri? Target(string url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && string.IsNullOrEmpty(u.UserInfo) && string.IsNullOrEmpty(u.Fragment)
            && (u.Scheme == Uri.UriSchemeHttps || (u.Scheme == Uri.UriSchemeHttp && u.IsLoopback))
            ? u
            : null;

    public static void Apply(ChannelRecord record, ChannelPlan plan, Neti.Abstractions.Security.ISecretProtector protector) {
        record.Name = plan.Name;
        record.Kind = plan.Kind;
        record.Enabled = plan.Enabled;
        (record.Approvals, record.Detections, record.MinSeverity) = (plan.Topics.Approvals, plan.Topics.Detections, plan.Topics.MinSeverity);
        var settings = new SortedDictionary<string, string>(plan.Settings, StringComparer.Ordinal);
        record.ProtectedUrl = null;
        if (plan.Kind == NotificationKind.Webhook && protector.IsAvailable && settings.TryGetValue(Url, out var url) && Uri.TryCreate(url, UriKind.Absolute, out var full)) {
            record.ProtectedUrl = protector.Protect(url, UrlContext(record.Id));
            settings[Url] = full.GetLeftPart(UriPartial.Authority);
        }
        record.Settings = JsonSerializer.Serialize(settings, ChannelJsonContext.Default.SortedDictionaryStringString);
        if (plan.Secret is not null) {
            record.Secret = plan.Secret.Length == 0 ? null : protector.Protect(plan.Secret, SecretContext(record.Id));
        }
    }

    public static ChannelChange Compare(ChannelRecord record, ChannelPlan plan, Neti.Abstractions.Security.ISecretProtector protector) {
        var change = ChannelChange.None;
        if (record.Name != plan.Name || record.Enabled != plan.Enabled || record.Topics != plan.Topics) {
            change |= ChannelChange.Display;
        }
        var stored = Settings(record, protector);
        if (record.Kind != plan.Kind || stored.Count != plan.Settings.Count
            || plan.Settings.Any(p => !stored.TryGetValue(p.Key, out var v) || v != p.Value)) {
            change |= ChannelChange.Delivery;
            if (plan.Kind == NotificationKind.Webhook && record.Kind == NotificationKind.Webhook && stored.GetValueOrDefault(Url) != plan.Settings.GetValueOrDefault(Url)) {
                change |= ChannelChange.HiddenUrl;
            }
        }
        if (plan.Secret is not null && !SameSecret(record, plan.Secret, protector)) {
            change |= ChannelChange.Delivery | ChannelChange.Secret;
        }
        return change;
    }

    private static bool SameSecret(ChannelRecord record, string secret, Neti.Abstractions.Security.ISecretProtector protector) {
        if (record.Secret is null) {
            return secret.Length == 0;
        }
        try {
            return protector.Unprotect(record.Secret, SecretContext(record.Id)) == secret;
        } catch (System.Security.Cryptography.CryptographicException) {
            return false;
        }
    }

    public static Dictionary<string, string> Settings(ChannelRecord record) =>
        JsonSerializer.Deserialize(record.Settings, ChannelJsonContext.Default.DictionaryStringString) ?? [];

    /// <summary>The settings with the webhook's full URL, which is stored encrypted; throws CryptographicException if it can't be read.</summary>
    public static Dictionary<string, string> Settings(ChannelRecord record, Neti.Abstractions.Security.ISecretProtector protector) {
        var settings = Settings(record);
        if (record.ProtectedUrl is { } sealedUrl) {
            settings[Url] = protector.Unprotect(sealedUrl, UrlContext(record.Id));
        }
        return settings;
    }

    // Webhook URLs often carry a key in their path or query, so only the origin is shown back, like a secret.
    public static NotificationChannelInfo ToInfo(ChannelRecord r) {
        var settings = Settings(r);
        if (r.Kind == NotificationKind.Webhook && settings.TryGetValue(Url, out var url)) {
            settings[Url] = Uri.TryCreate(url, UriKind.Absolute, out var u) ? u.GetLeftPart(UriPartial.Authority) : "";
        }
        return new(r.Id, r.Name, r.Kind, r.Enabled, settings, r.Secret is not null, r.LastSentAt, r.LastError, r.Topics);
    }

    public static string Describe(ChannelRecord r) {
        var s = Settings(r);
        string V(string key) => s.TryGetValue(key, out var v) ? v : "?";
        var target = r.Kind switch {
            NotificationKind.Smtp => $"{V(Host)}:{V(Port)} {V(Security)}, {V(From)} -> {V(To)}",
            NotificationKind.Graph => $"tenant {V(Tenant)}, app {V(ClientId)}, {V(Sender)} -> {V(To)}",
            NotificationKind.Teams => Uri.TryCreate(V(Url), UriKind.Absolute, out var u) ? u.Host + u.AbsolutePath : "?",
            _ => Uri.TryCreate(V(Url), UriKind.Absolute, out var u) ? u.Host : "?",
        };
        return $"{r.Kind}, {(r.Enabled ? "enabled" : "disabled")}, {Describe(r.Topics)}, {target}, {(r.Secret is null ? "no secret" : "secret stored")}";
    }

    private static string Describe(NotificationTopics t) => string.Join(" and ", new[] {
        t.Approvals ? "approvals" : null, t.Detections ? $"blocked detections from {t.MinSeverity}" : null,
    }.OfType<string>());

    public static string Truncate(string message) => message.Length <= 1000 ? message : message[..997] + "...";
}

[JsonSerializable(typeof(Dictionary<string, string>))]
[JsonSerializable(typeof(SortedDictionary<string, string>))]
internal sealed partial class ChannelJsonContext : JsonSerializerContext;
