using System.Text.Json;
using System.Text.Json.Serialization;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;

namespace Neti.Modules.Approvals.Contracts;

/// <summary>The kind of value a rule expects in an argument.</summary>
[JsonConverter(typeof(JsonStringEnumConverter<RuleValueKind>))]
public enum RuleValueKind {
    /// <summary>Text.</summary>
    Text,

    /// <summary>A number.</summary>
    Number,

    /// <summary>True or false.</summary>
    TrueFalse,
}

/// <summary>An argument, named with dots when it's inside another object, that must equal one of the values.</summary>
public sealed record RuleArgument(string Name, RuleValueKind Kind, IReadOnlyList<string> Values);

/// <summary>A person or an access group, with the name it had when the rule was saved.</summary>
public sealed record RuleSubject(string Id, string? Name);

/// <summary>
/// What a call must match for a rule to apply: the operation, the person (one of the people, or in one of the groups) and
/// every argument. An empty part isn't checked.
/// </summary>
public sealed record RuleConditions(
    string? Operation, IReadOnlyList<RuleSubject> People, IReadOnlyList<RuleSubject> Groups, IReadOnlyList<RuleArgument> Arguments) {
    /// <summary>Whether nothing is checked.</summary>
    [JsonIgnore]
    public bool IsEmpty => Operation is null && People.Count == 0 && Groups.Count == 0 && Arguments.Count == 0;

    /// <summary>The conditions in words, one per part.</summary>
    public IReadOnlyList<string> Describe(bool showValues = true) {
        var parts = new List<string>();
        if (Operation is not null) {
            parts.Add($"runs {Operation}");
        }
        parts.AddRange(Arguments.Select(a => !showValues ? $"{a.Name} is hidden"
            : a.Values.Count == 1 ? $"{a.Name} is {Quote(a, a.Values[0])}" : $"{a.Name} is one of {string.Join(", ", a.Values.Select(v => Quote(a, v)))}"));
        if (People.Count + Groups.Count > 0) {
            parts.Add("is made by " + string.Join(" or ", People.Select(p => p.Name ?? p.Id).Concat(Groups.Select(g => $"anyone in {g.Name ?? "a deleted group"}"))));
        }
        return parts;
    }

    /// <summary>Whether both check the same things, whatever the order and the names people and groups had.</summary>
    public bool SameAs(RuleConditions? other) => other is not null && Key == other.Key;

    private string Key => JsonSerializer.Serialize(new {
        Operation,
        People = People.Select(p => p.Id).Order(StringComparer.Ordinal),
        Groups = Groups.Select(g => g.Id).Order(StringComparer.Ordinal),
        Arguments = Arguments.OrderBy(a => a.Name, StringComparer.Ordinal).Select(a => new { a.Name, a.Kind, Values = a.Values.Order(StringComparer.Ordinal) }),
    });

    private static string Quote(RuleArgument argument, string value) => argument.Kind == RuleValueKind.Text ? $"\"{value}\"" : value;
}

/// <summary>
/// A rule for some of a tool's calls. It beats the tool's own rule; when several match, the strictest applies.
/// <c>CoversHigh</c> lets a rule that never asks cover high-risk calls too.
/// </summary>
public sealed record ConditionalRuleInfo(
    Guid Id, Guid ServerId, string Server, string Tool, ToolApprovalRule Rule, RuleConditions Conditions, bool CoversHigh, Guid? FromRequest,
    DateTimeOffset UpdatedAt, string UpdatedBy);

/// <summary>Add a rule with conditions, or change one when <c>Id</c> is set. Replies <see cref="ApprovalResult"/>.</summary>
public sealed record SaveConditionalRule(
    Guid? Id, Guid ServerId, string Server, string Tool, ToolApprovalRule Rule, RuleConditions Conditions, bool CoversHigh, Guid? FromRequest,
    ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.rule.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}

/// <summary>Remove a rule with conditions. Replies <see cref="ApprovalResult"/>.</summary>
public sealed record RemoveConditionalRule(Guid Id, ApprovalActor Actor) : IAuditedCommand {
    string IAuditedCommand.AuditAction => "approval.rule.changed";

    IAuditActor? IAuditedCommand.AuditActor => Actor;

    string? IAuditedCommand.RequiredPermission => NetiPermissions.ApprovalsManage;
}

/// <summary>
/// Which recorded requests from the last 30 days a rule would have applied to; without conditions, all of them. Groups aren't looked up here: list their
/// members as people. Replies <see cref="ConditionalRulePreview"/>.
/// </summary>
public sealed record PreviewConditionalRule(Guid ServerId, string Tool, ToolApprovalRule Rule, RuleConditions Conditions, bool CoversHigh);

/// <summary>How many recorded requests were checked and matched, and the newest that matched.</summary>
public sealed record ConditionalRulePreview(int Checked, int Matched, IReadOnlyList<ApprovalInfo> Newest);
