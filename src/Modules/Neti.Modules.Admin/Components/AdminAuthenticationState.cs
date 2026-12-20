using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server;
using Microsoft.Extensions.Logging;
using Neti.Abstractions.Security;
using Neti.Modules.Auth.Contracts;
using Wolverine.Runtime;

namespace Neti.Modules.Admin;

/// <summary>Checks an open admin page every minute, so a person signed out everywhere loses it without reloading.</summary>
internal sealed class AdminAuthenticationState(ILoggerFactory logging, IWolverineRuntime runtime) : RevalidatingServerAuthenticationStateProvider(logging) {
    protected override TimeSpan RevalidationInterval => TimeSpan.FromMinutes(1);

    protected override async Task<bool> ValidateAuthenticationStateAsync(AuthenticationState authenticationState, CancellationToken cancellationToken) {
        var user = authenticationState.User;
        if (user.FindFirst(NetiClaims.Subject)?.Value is not { } subject || !long.TryParse(user.FindFirst(NetiClaims.AuthTime)?.Value, out var signedInAt)) {
            return true;
        }
        var answer = await new Wolverine.Runtime.MessageBus(runtime).InvokeAsync<SignInCurrent>(new IsSignInCurrent(subject, signedInAt), cancellationToken)
            .ConfigureAwait(false);
        return answer.Current;
    }
}
