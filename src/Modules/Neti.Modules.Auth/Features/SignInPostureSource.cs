using Microsoft.Extensions.Options;
using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Reports the effective sign-in settings for the security posture.</summary>
public sealed class SignInPostureSource {
    private readonly IOptions<AuthOptions> _options;

    internal SignInPostureSource(IOptions<AuthOptions> options) => _options = options;

    public SignInPosture Current() {
        var o = _options.Value;
        var registration = o.Registration;
        return new SignInPosture(
            o.Issuer.StartsWith("https://", StringComparison.OrdinalIgnoreCase),
            o.AccessTokenLifetime, o.RefreshTokenLifetime, o.SessionMaxLifetime,
            o.Administrators.SessionLifetime, o.AccountSessionLifetime, o.ConsentLifetime,
            !registration.Enabled ? RegistrationPosture.Off
            : registration.AllowedRedirectUris.Count > 0 || !string.IsNullOrEmpty(registration.InitialAccessToken) ? RegistrationPosture.Limited
            : RegistrationPosture.Open);
    }
}
