namespace Neti.Abstractions.Security;

/// <summary>Claim types on an authenticated Neti principal.</summary>
public static class NetiClaims {
    /// <summary>The user the token was issued to.</summary>
    public const string Subject = "sub";

    /// <summary>The OAuth client the token was issued to.</summary>
    public const string ClientId = "client_id";

    /// <summary>Display name of the subject, e.g. an email address. For people to read, never to decide access.</summary>
    public const string Name = "name";

    /// <summary>A role; administrators carry <see cref="AdminRole"/>.</summary>
    public const string Role = "role";

    /// <summary>The role of a signed-in administrator.</summary>
    public const string AdminRole = "admin";

    /// <summary>The AI client sign-in the token descends from.</summary>
    public const string SignIn = "sid";

    /// <summary>One granted scope per claim.</summary>
    public const string Scope = "scope";

    /// <summary>When the person signed in to this area, in Unix seconds.</summary>
    public const string AuthTime = "auth_time";
}
