using System.Collections.Concurrent;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Neti.Abstractions.Security;
using Npgsql;

namespace Neti.Modules.Auth;

/// <summary>
/// Identity providers set up in the admin interface, registered as authentication schemes while Neti runs so a change
/// needs no restart. Public only so Wolverine's generated handlers can take it.
/// </summary>
public sealed partial class DynamicProviders : IDisposable {
    private readonly IDbContextFactory<AuthDbContext> _databases;
    private readonly ISecretProtector _protector;
    private readonly IAuthenticationSchemeProvider _schemes;
    private readonly IOptionsMonitorCache<OpenIdConnectOptions> _optionsCache;
    private readonly ILogger<DynamicProviders> _logger;
    private readonly HashSet<string> _configured;
    private readonly SemaphoreSlim _reload = new(1, 1);
    private ConcurrentDictionary<string, ProviderOptions> _current = new(StringComparer.Ordinal);
    private ConcurrentDictionary<string, ProviderOptions> _testable = new(StringComparer.Ordinal);

    internal DynamicProviders(IDbContextFactory<AuthDbContext> databases, ISecretProtector protector, IAuthenticationSchemeProvider schemes,
        IOptionsMonitorCache<OpenIdConnectOptions> optionsCache, IOptions<AuthOptions> auth, ILogger<DynamicProviders> logger) {
        _databases = databases;
        _protector = protector;
        _schemes = schemes;
        _optionsCache = optionsCache;
        _logger = logger;
        _configured = [.. auth.Value.Providers.Select(p => p.Name), IdentityProvider.DevName];
    }

    /// <inheritdoc />
    public void Dispose() => _reload.Dispose();

    internal IReadOnlyCollection<ProviderOptions> All => [.. _current.Values.OrderBy(p => p.Name, StringComparer.Ordinal)];

    /// <summary>A provider set up in the admin interface, switched on or off, for a test sign-in by an administrator.</summary>
    internal ProviderOptions? FindForTest(string name) => _testable.GetValueOrDefault(name);

    internal bool IsConfigured(string name) => _configured.Contains(name);

    internal bool TryGetByScheme(string scheme, out ProviderOptions options) {
        var name = scheme.StartsWith("neti.idp.", StringComparison.Ordinal) ? scheme["neti.idp.".Length..] : scheme;
        return _testable.TryGetValue(name, out options!);
    }

    internal static string SecretContext(string name) => $"auth.provider.secret:{name}";

    internal async Task ReloadAsync(CancellationToken ct) {
        await _reload.WaitAsync(ct).ConfigureAwait(false);
        try {
            var db = await _databases.CreateDbContextAsync(ct).ConfigureAwait(false);
            List<ProviderRecord> records;
            await using (db.ConfigureAwait(false)) {
                records = await db.Providers.AsNoTracking().ToListAsync(ct).ConfigureAwait(false);
            }
            var next = new ConcurrentDictionary<string, ProviderOptions>(StringComparer.Ordinal);
            foreach (var record in records.Where(r => !_configured.Contains(r.Name))) {
                try {
                    var secret = record.ClientSecret is null ? null : _protector.Unprotect(record.ClientSecret, SecretContext(record.Name));
                    next[record.Name] = ProviderPresets.ToOptions(record, secret);
                } catch (System.Security.Cryptography.CryptographicException ex) {
                    LogSecretUnreadable(_logger, ex, record.Name);
                }
            }
            var enabled = new ConcurrentDictionary<string, ProviderOptions>(
                next.Where(p => records.Any(r => r.Name == p.Key && r.Enabled)), StringComparer.Ordinal);
            foreach (var name in _testable.Keys.Union(next.Keys)) {
                var scheme = $"neti.idp.{name}";
                _schemes.RemoveScheme(scheme);
                _optionsCache.TryRemove(scheme);
                if (next.TryGetValue(name, out var options)) {
                    _schemes.AddScheme(new AuthenticationScheme(scheme, options.DisplayName, typeof(OpenIdConnectHandler)));
                }
            }
            _testable = next;
            _current = enabled;
        } finally {
            _reload.Release();
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "Identity provider {Name} has a client secret that can't be read; it is left out until its secret is entered again")]
    private static partial void LogSecretUnreadable(ILogger logger, Exception ex, string name);
}

/// <summary>Configures each admin-defined provider's OpenID Connect scheme exactly as a configured one.</summary>
internal sealed class DynamicOidcOptions(DynamicProviders providers, IOptions<AuthOptions> auth) : IConfigureNamedOptions<OpenIdConnectOptions> {
    public void Configure(string? name, OpenIdConnectOptions options) {
        if (name is not null && providers.TryGetByScheme(name, out var provider)) {
            ProviderSchemes.ConfigureOidc(options, IdentityProvider.From(provider), provider, auth.Value);
        }
    }

    public void Configure(OpenIdConnectOptions options) => Configure(Options.DefaultName, options);
}

/// <summary>Registers the admin-defined providers at start, once the database is reachable.</summary>
internal sealed class DynamicProvidersLoader(DynamicProviders providers) : BackgroundService {
    protected override async Task ExecuteAsync(CancellationToken stoppingToken) {
        for (var attempt = 0; attempt < 60 && !stoppingToken.IsCancellationRequested; attempt++) {
            try {
                await providers.ReloadAsync(stoppingToken).ConfigureAwait(false);
                return;
            } catch (Exception ex) when (ex is NpgsqlException or InvalidOperationException) {
                await Task.Delay(TimeSpan.FromSeconds(2), stoppingToken).ConfigureAwait(false);
            }
        }
    }
}
