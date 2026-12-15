using Microsoft.AspNetCore.Components.Authorization;
using Neti.Abstractions.Security;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Admin.Components;

internal static class AdminActor {
    public static async Task<Actor> FromAsync(Task<AuthenticationState>? state) {
        var user = state is null ? null : (await state.ConfigureAwait(false)).User;
        var subject = user?.FindFirst(NetiClaims.Subject)?.Value
            ?? throw new InvalidOperationException("Admin pages require a signed-in administrator.");
        return new Actor(subject, user.FindFirst(NetiClaims.Name)?.Value);
    }
}
