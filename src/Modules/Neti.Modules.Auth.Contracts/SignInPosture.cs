namespace Neti.Modules.Auth.Contracts;

/// <summary>The sign-in settings the security posture checks. Replies <see cref="SignInPosture"/>.</summary>
public sealed record GetSignInPosture;

/// <summary>Effective sign-in settings, after defaults and the security level.</summary>
public sealed record SignInPosture(
    bool HttpsIssuer,
    TimeSpan AccessTokenLifetime,
    TimeSpan RefreshTokenLifetime,
    TimeSpan SessionMaxLifetime,
    TimeSpan AdminSessionLifetime,
    TimeSpan AccountSessionLifetime,
    TimeSpan ConsentLifetime,
    RegistrationPosture Registration);

/// <summary>How open dynamic client registration is.</summary>
public enum RegistrationPosture {
    Off,

    /// <summary>On, but limited to listed redirect URIs or an initial access token.</summary>
    Limited,

    Open,
}
