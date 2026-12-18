using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;

namespace Neti.Persistence;

/// <summary>
/// Where Neti keeps its data. With <c>ConnectionStrings:Postgres</c> set, everything is durable in Postgres; without it,
/// Neti runs in memory mode on one node: a throwaway SQLite database that is wiped at every start and removed on shutdown.
/// </summary>
public static class NetiStorage {
    private static readonly Lazy<string> Directory = new(CreateDirectory);

    /// <summary>Whether no Postgres connection string is configured.</summary>
    public static bool IsMemory(IConfiguration configuration) =>
        string.IsNullOrWhiteSpace(configuration.GetConnectionString(ModuleDatabases.ConnectionStringName));

    /// <summary>Whether a context is running on memory mode's SQLite database.</summary>
    public static bool IsMemory(DbContext db) => db?.Database.ProviderName == "Microsoft.EntityFrameworkCore.Sqlite";

    /// <summary>The memory-mode database, shared by every module and by Wolverine's message storage.</summary>
    public static string MemoryConnectionString => new SqliteConnectionStringBuilder {
        DataSource = Path.Combine(Directory.Value, "neti.db"),
        DefaultTimeout = 30,
        ForeignKeys = true,
    }.ToString();

    /// <summary>Removes the memory-mode database; called when the host stops.</summary>
    public static void DeleteMemoryDatabase() {
        if (!Directory.IsValueCreated) {
            return;
        }
        SqliteConnection.ClearAllPools();
        try {
            System.IO.Directory.Delete(Directory.Value, recursive: true);
        } catch (IOException) {
        } catch (UnauthorizedAccessException) {
        }
    }

    private static string CreateDirectory() {
        var path = Path.Combine(Path.GetTempPath(), $"neti-memory-{Environment.ProcessId}");
        if (System.IO.Directory.Exists(path)) {
            System.IO.Directory.Delete(path, recursive: true);
        }
        if (OperatingSystem.IsWindows()) {
            System.IO.Directory.CreateDirectory(path);
        } else {
            System.IO.Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }
        using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = Path.Combine(path, "neti.db") }.ToString());
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "PRAGMA journal_mode=WAL;";
        command.ExecuteNonQuery();
        return path;
    }
}
