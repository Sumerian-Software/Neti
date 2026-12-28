using Neti.Modules.Auth.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Lists the directories people can be read from.</summary>
public static class ListDirectoriesHandler {
    /// <summary>Wolverine handler.</summary>
    public static DirectoryList Handle(ListDirectories query, EntraDirectory directory) {
        ArgumentNullException.ThrowIfNull(directory);
        return new([.. directory.Providers.Select(p => new SignInDirectory(p.Name, p.DisplayName))]);
    }
}

/// <summary>Reads the members of directory groups.</summary>
public static class ReadDirectoryMembersHandler {
    /// <summary>Wolverine handler.</summary>
    public static Task<DirectoryMembers> Handle(ReadDirectoryMembers query, EntraDirectory directory, CancellationToken cancellationToken) {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(directory);
        return directory.ReadAsync(query.Provider, query.Groups, cancellationToken);
    }
}
