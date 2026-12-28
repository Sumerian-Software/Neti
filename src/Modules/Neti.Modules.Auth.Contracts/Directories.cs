namespace Neti.Modules.Auth.Contracts;

/// <summary>Identity providers whose directory Neti can read people from. Replies <see cref="DirectoryList"/>.</summary>
public sealed record ListDirectories;

/// <summary>The providers people can be read from; empty when none supports it.</summary>
public sealed record DirectoryList(IReadOnlyList<SignInDirectory> Items);

/// <summary>A provider whose directory can be read.</summary>
public sealed record SignInDirectory(string Provider, string DisplayName);

/// <summary>Reads the direct members of directory groups, without changing anything. Replies <see cref="DirectoryMembers"/>.</summary>
public sealed record ReadDirectoryMembers(string Provider, IReadOnlyList<ProviderGroupMatch> Groups);

/// <summary>
/// The enabled accounts in the groups, each once, and how many disabled ones were left out. Problem says why the read
/// failed; the list is then empty, never partial.
/// </summary>
public sealed record DirectoryMembers(IReadOnlyList<DirectoryMember> People, int Disabled, string? Problem);

/// <summary>Someone in the directory, with the subject they will sign in as and the claims expected at their sign-in.</summary>
public sealed record DirectoryMember(string Subject, string? Name, IReadOnlyList<DirectoryClaim> Claims);

/// <summary>A claim expected at sign-in, e.g. groups = an Entra group id.</summary>
public sealed record DirectoryClaim(string Type, string Value);

/// <summary>
/// Asks Entra which Microsoft Graph permissions a provider's app registration holds. Changes nothing. Recent allows an answer
/// from the last few minutes; otherwise Entra is asked now, with a new token. Replies <see cref="DirectoryPermissions"/>.
/// </summary>
public sealed record CheckDirectoryPermissions(string Provider, bool Recent = false);

/// <summary>
/// The permissions Neti can use. ConsentUrl is Microsoft's page to approve the ones listed on the app registration. Problem
/// says why the check couldn't run; Items is then empty. Fault is set when the cause also stops people signing in.
/// </summary>
public sealed record DirectoryPermissions(
    IReadOnlyList<DirectoryPermissionInfo> Items, string? Tenant, string? ClientId, Uri? ConsentUrl, string? Problem, SignInFault Fault = SignInFault.None) {
    /// <summary>Whether nobody can sign in with the provider.</summary>
    public bool SignInBroken => Fault != SignInFault.None;
}

/// <summary>What Entra doesn't accept about a provider's settings.</summary>
public enum SignInFault {
    /// <summary>Nothing known to be wrong.</summary>
    None,

    /// <summary>The client secret has expired.</summary>
    SecretExpired,

    /// <summary>The client ID or secret is wrong.</summary>
    CredentialsWrong,

    /// <summary>The tenant ID is wrong.</summary>
    TenantUnknown,

    /// <summary>The app is switched off in Entra.</summary>
    AppDisabled,
}

/// <summary>One application permission, Microsoft's ID for it and what Neti needs it for. Granted is null when Graph didn't say.</summary>
public sealed record DirectoryPermissionInfo(string Name, string Id, string Purpose, bool? Granted);
