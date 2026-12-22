using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Authorization;
using MudBlazor;
using Neti.Abstractions.Security;

namespace Neti.Modules.Admin.Components;

/// <summary>
/// Asks for a recent sign-in before high-impact changes, so a session left open or borrowed can't make them. Signing in
/// again asks the person at their identity provider even when they still have a session there.
/// </summary>
internal sealed class FreshSignIn(IDialogService dialogs, NavigationManager navigation, Microsoft.Extensions.Configuration.IConfiguration configuration) {
    private TimeSpan Window => TimeSpan.TryParse(configuration["Neti:Admin:FreshSignInWindow"], System.Globalization.CultureInfo.InvariantCulture, out var window)
        ? window
        : TimeSpan.FromMinutes(10);

    /// <summary>True when the sign-in is recent enough; otherwise offers to sign in again and returns false.</summary>
    /// <param name="state">The person's sign-in.</param>
    /// <param name="change">What they're doing, to start a sentence.</param>
    /// <param name="keepForm">Keeps what a form holds; runs just before leaving to sign in.</param>
    /// <param name="returnTo">The local address to come back to, when it isn't this page's.</param>
    public async Task<bool> EnsureAsync(Task<AuthenticationState>? state, string change, Func<Task>? keepForm = null, string? returnTo = null) {
        var user = state is null ? null : (await state.ConfigureAwait(true)).User;
        if (long.TryParse(user?.FindFirst(NetiClaims.AuthTime)?.Value, System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out var at)
            && DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(at) <= Window) {
            return true;
        }
        if (await dialogs.ConfirmAsync("Sign in again first",
                $"{change} needs a sign-in from the last {(Window.TotalMinutes >= 1 ? $"{Window.TotalMinutes:0} minutes" : $"{Window.TotalSeconds:0} seconds")}, so a session left open can't do it. "
                + (keepForm is null ? "You'll come back to this page; then do it again." : "You'll come back to this page with what you entered still here; then do it again."),
                "Sign in again", destructive: false).ConfigureAwait(true)) {
            if (keepForm is not null) {
                await keepForm().ConfigureAwait(true);
            }
            var here = returnTo ?? "/" + navigation.ToBaseRelativePath(navigation.Uri);
            navigation.NavigateTo($"{NetiAuthorization.AdminSignInPath}?fresh=1&ReturnUrl={Uri.EscapeDataString(here)}", forceLoad: true);
        }
        return false;
    }
}
