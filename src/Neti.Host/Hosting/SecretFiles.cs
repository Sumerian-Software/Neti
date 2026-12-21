using Microsoft.Extensions.Configuration.EnvironmentVariables;

namespace Neti.Host.Hosting;

internal static class SecretFiles {
    public static void AddNetiSecretFiles(this ConfigurationManager configuration) {
        var directory = configuration["NETI_SECRETS_DIR"] is { Length: > 0 } custom ? custom : "/run/secrets";
        configuration.AddKeyPerFile(directoryPath: Path.GetFullPath(directory), optional: true);

        var sources = configuration.Sources;
        var environment = sources.ToList().FindIndex(s => s is EnvironmentVariablesConfigurationSource { Prefix: null or "" });
        if (environment >= 0) {
            var secretFiles = sources[^1];
            sources.RemoveAt(sources.Count - 1);
            sources.Insert(environment, secretFiles);
        }
    }
}
