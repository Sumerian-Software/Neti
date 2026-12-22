using System.Net;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Neti.Host.Hosting;
using Neti.Modules.Auth;
using Xunit;

namespace Neti.Tests;

/// <summary>Neti in memory mode with dev sign-in and one client, described by a stubbed metadata document.</summary>
public sealed class NetiFixture : IAsyncLifetime {
    public const string ClientId = "https://claude.ai/oauth/claude-code-client-metadata";
    public const string Passphrase = "test-passphrase-only";

    private WebApplication? _app;

    public Uri Address { get; private set; } = null!;

    public async ValueTask InitializeAsync() {
        _app = NetiHost.Build([
            "--environment=Development",
            "--urls=http://127.0.0.1:0",
            "--ConnectionStrings:Postgres=",
            "--ConnectionStrings:Redis=",
            "--Neti:Auth:Issuer=http://localhost",
            "--Neti:Auth:DevSignIn:Enabled=true",
            $"--Neti:Auth:DevSignIn:Password={Passphrase}",
            "--Neti:Auth:Administrators:Subjects:0=dev:owner@example.com",
            "--Neti:Auth:ClientMetadataDocuments:Enabled=true",
            "--Neti:Auth:ClientMetadataDocuments:AllowedHosts:0=claude.ai",
        ], builder => builder.Services.AddHttpClient(SafeHttp.ClientName)
            .ConfigurePrimaryHttpMessageHandler(() => new MetadataDocument()));
        await _app.StartAsync();
        Address = new Uri(_app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First());
    }

    public async ValueTask DisposeAsync() {
        if (_app is not null) {
            await _app.StopAsync();
            await _app.DisposeAsync();
        }
    }

    private sealed class MetadataDocument : HttpMessageHandler {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) {
                Content = JsonContent.Create(new {
                    client_id = ClientId,
                    client_name = "Claude Code",
                    redirect_uris = new[] { "http://localhost/callback", "http://127.0.0.1/callback" },
                }),
            });
    }
}
