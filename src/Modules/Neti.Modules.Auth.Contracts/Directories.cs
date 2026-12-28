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
