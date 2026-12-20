namespace Neti.Modules.Admin.Components.Layout;

/// <summary>The light or dark choice read from cookies, so the first render already uses the right mode.</summary>
/// <param name="Choice">"light" or "dark" when the admin picked one; null to follow the system.</param>
/// <param name="System">The system mode last seen in this browser.</param>
internal sealed record ThemeMode(string? Choice, string? System) {
    public const string ChoiceCookie = "neti.theme";
    public const string SystemCookie = "neti.theme.system";
    public const string Dark = "dark";
    public const string Light = "light";
}
