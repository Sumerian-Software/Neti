using Neti.Modules.PromptSecurity.Contracts;

namespace Neti.Modules.PromptSecurity;

/// <summary>Scans content for the gateway and answers questions about prompt security.</summary>
public static class PromptSecurityQueryHandler {
    /// <summary>Wolverine handler.</summary>
    public static async Task<ScanVerdict> Handle(ScanContent scan, IPromptScanner scanner, CancellationToken cancellationToken) =>
        await scanner.ScanAsync(scan.Request, cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<PromptSecuritySettings> Handle(GetPromptSecuritySettings query, IPromptSecurityQueries queries, CancellationToken cancellationToken) =>
        await queries.GetSettingsAsync(cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<DetectionPage> Handle(ListDetections query, IPromptSecurityQueries queries, CancellationToken cancellationToken) =>
        await queries.ListDetectionsAsync(query.Query, cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static async Task<DetectionCounts> Handle(CountDetectionsByRule query, IPromptSecurityQueries queries, CancellationToken cancellationToken) =>
        new(await queries.CountByRuleAsync(query.Since, cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<ServerDetectionCounts> Handle(CountDetectionsByServer query, IPromptSecurityQueries queries, CancellationToken cancellationToken) =>
        new(await queries.CountByServerAsync(query.Since, cancellationToken).ConfigureAwait(false));

    /// <summary>Wolverine handler.</summary>
    public static async Task<DetectionSummary> Handle(GetDetectionSummary query, IPromptSecurityQueries queries, CancellationToken cancellationToken) =>
        await queries.GetSummaryAsync(query.Since, cancellationToken).ConfigureAwait(false);

    /// <summary>Wolverine handler.</summary>
    public static ScannerHealth Handle(GetScannerHealth query, IPromptSecurityQueries queries) => queries.Health;

    /// <summary>Wolverine handler.</summary>
    public static RuleTestResult Handle(TestCustomRule query, IPromptSecurityQueries queries) => queries.TestCustomRule(query.Rule, query.Sample);
}
