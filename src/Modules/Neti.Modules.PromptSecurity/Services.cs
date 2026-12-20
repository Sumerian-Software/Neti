using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Scans gateway traffic for prompt injection. Called on every tool call, so it never touches the database.</summary>
public interface IPromptScanner {
    /// <summary>Scans one piece of content under the effective mode for its server.</summary>
    ValueTask<ScanVerdict> ScanAsync(ScanRequest request, CancellationToken cancellationToken);
}

/// <summary>Reads prompt security settings and detections for the admin UI.</summary>
public interface IPromptSecurityQueries {
    /// <summary>Settings, rules, allowances and server modes.</summary>
    ValueTask<PromptSecuritySettings> GetSettingsAsync(CancellationToken cancellationToken);

    /// <summary>Detections matching the query, newest first.</summary>
    ValueTask<DetectionPage> ListDetectionsAsync(DetectionQuery query, CancellationToken cancellationToken);

    /// <summary>Detection counts per rule since a point in time.</summary>
    ValueTask<IReadOnlyDictionary<string, int>> CountByRuleAsync(DateTimeOffset since, CancellationToken cancellationToken);

    /// <summary>Totals since a point in time.</summary>
    ValueTask<DetectionSummary> GetSummaryAsync(DateTimeOffset since, CancellationToken cancellationToken);

    /// <summary>Detection counts per server since a point in time.</summary>
    ValueTask<IReadOnlyDictionary<Guid, int>> CountByServerAsync(DateTimeOffset since, CancellationToken cancellationToken);

    /// <summary>This node's scanner health.</summary>
    ScannerHealth Health { get; }

    /// <summary>Checks a custom rule and runs it over sample text, without saving anything.</summary>
    RuleTestResult TestCustomRule(CustomRuleDraft rule, string sample);
}
