using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Auth;

/// <summary>What a sign-in came from: a readable app and system, and the client address.</summary>
internal sealed partial record SignInDevice(string? Label, string? Address) {
    private static readonly (string Token, string Name)[] Apps = [
        ("Claude", "Claude"), ("ChatGPT", "ChatGPT"), ("Copilot", "Copilot"), ("Cursor", "Cursor"), ("Windsurf", "Windsurf"),
        ("VSCode", "VS Code"), ("Code/", "VS Code"), ("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari"),
        ("python-httpx", "Python"), ("python-requests", "Python"), ("node", "Node.js"), ("undici", "Node.js"), ("okhttp", "Android app"),
        ("curl/", "curl"),
    ];

    private static readonly (string Token, string Name)[] Systems = [
        ("Windows", "Windows"), ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS X", "macOS"), ("Macintosh", "macOS"), ("Android", "Android"),
        ("CrOS", "ChromeOS"), ("Linux", "Linux"), ("darwin", "macOS"), ("win32", "Windows"),
    ];

    public static SignInDevice From(HttpContext http) =>
        new(Describe(http.Request.Headers.UserAgent.ToString()), AuditContext.ClientIp ?? http.Connection.RemoteIpAddress?.ToString());

    internal static string? Describe(string? userAgent) {
        if (string.IsNullOrWhiteSpace(userAgent)) {
            return null;
        }
        var app = Apps.FirstOrDefault(a => userAgent.Contains(a.Token, StringComparison.OrdinalIgnoreCase)).Name
            ?? (FirstProduct().Match(userAgent) is { Success: true } m ? $"Unrecognised app ({m.Groups[1].Value})" : null);
        var system = Systems.FirstOrDefault(s => userAgent.Contains(s.Token, StringComparison.OrdinalIgnoreCase)).Name;
        var label = (app, system) switch {
            (not null, not null) => $"{app} on {system}",
            (not null, null) => app,
            (null, not null) => system,
            _ => null,
        };
        return label is { Length: > 80 } ? label[..80] : label;
    }

    [GeneratedRegex(@"^([A-Za-z][\w.\-]{1,40})")]
    private static partial Regex FirstProduct();
}
