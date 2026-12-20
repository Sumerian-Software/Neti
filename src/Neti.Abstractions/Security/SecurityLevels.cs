using System.Globalization;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Configuration.Memory;

namespace Neti.Abstractions.Security;

/// <summary>The levels in docs/security.md, from least to most restricted.</summary>
public enum SecurityLevel {
    Open,
    Standard,
    Hardened,
    Private,
}

/// <summary>The security level setting and the defaults each level brings.</summary>
public static class SecurityLevels {
    public const string Key = "Neti:Security:Level";

    public static readonly TimeSpan HardenedAccessToken = TimeSpan.FromMinutes(15);
    public static readonly TimeSpan HardenedRefreshToken = TimeSpan.FromDays(7);
    public static readonly TimeSpan HardenedSessionMax = TimeSpan.FromDays(14);
    public static readonly TimeSpan HardenedAdminSession = TimeSpan.FromHours(2);
    public static readonly TimeSpan HardenedAccountSession = TimeSpan.FromHours(2);
    public static readonly TimeSpan HardenedConsent = TimeSpan.FromDays(30);

    /// <summary>The configured level, or null when none is set.</summary>
    public static SecurityLevel? Configured(IConfiguration configuration) {
        var value = configuration[Key];
        if (string.IsNullOrWhiteSpace(value)) {
            return null;
        }
        return Enum.TryParse<SecurityLevel>(value, ignoreCase: true, out var level) && Enum.IsDefined(level) && !value.Trim().All(char.IsAsciiDigit)
            ? level
            : throw new InvalidOperationException($"{Key} must be Open, Standard, Hardened or Private, not '{value}'.");
    }

    /// <summary>
    /// Adds the configured level's defaults beneath every other configuration source, so any setting made anywhere
    /// still overrides them.
    /// </summary>
    public static void AddSecurityLevelDefaults(IConfigurationBuilder builder, IConfiguration configuration) {
        if (Configured(configuration) is not { } level) {
            return;
        }
        var defaults = Defaults(level);
        if (defaults.Count > 0) {
            builder.Sources.Insert(0, new MemoryConfigurationSource { InitialData = defaults });
        }
    }

    public static IReadOnlyDictionary<string, string?> Defaults(SecurityLevel level) {
        if (level < SecurityLevel.Hardened) {
            return new Dictionary<string, string?>();
        }
        static string Format(TimeSpan value) => value.ToString("c", CultureInfo.InvariantCulture);
        return new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase) {
            ["Neti:Auth:AccessTokenLifetime"] = Format(HardenedAccessToken),
            ["Neti:Auth:RefreshTokenLifetime"] = Format(HardenedRefreshToken),
            ["Neti:Auth:SessionMaxLifetime"] = Format(HardenedSessionMax),
            ["Neti:Auth:Administrators:SessionLifetime"] = Format(HardenedAdminSession),
            ["Neti:Auth:AccountSessionLifetime"] = Format(HardenedAccountSession),
            ["Neti:Auth:ConsentLifetime"] = Format(HardenedConsent),
        };
    }
}
