using Microsoft.AspNetCore.Components.Authorization;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Admin.Components;

/// <summary>The signed-in person's permissions, resolved on every check so a role change applies to an open page's next action.</summary>
internal sealed class AdminSession : IDisposable {
    private readonly AuthenticationStateProvider _authentication;
    private readonly PermissionsClient _permissions;
    private Task<AuthenticationState> _state;

    public AdminSession(AuthenticationStateProvider authentication, PermissionsClient permissions) {
        _authentication = authentication;
        _permissions = permissions;
        _state = authentication.GetAuthenticationStateAsync();
        authentication.AuthenticationStateChanged += Changed;
    }

    public async Task<PersonPermissions> CurrentAsync() {
        var user = (await _state.ConfigureAwait(false)).User;
        return user.FindFirst(NetiClaims.Subject)?.Value is { } subject
            ? await _permissions.ForAsync(subject, CancellationToken.None).ConfigureAwait(false)
            : new PersonPermissions(false, new HashSet<string>(), []);
    }

    /// <summary>The signed-in person's subject, or null.</summary>
    public async Task<string?> SubjectAsync() => (await _state.ConfigureAwait(false)).User.FindFirst(NetiClaims.Subject)?.Value;

    public async Task<bool> CanAsync(string permission) => (await CurrentAsync().ConfigureAwait(false)).Has(permission);

    public void Dispose() => _authentication.AuthenticationStateChanged -= Changed;

    private void Changed(Task<AuthenticationState> state) => _state = state;
}
