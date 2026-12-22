using System.Collections.Frozen;
using Neti.Modules.Auth;
using Xunit;

namespace Neti.Tests;

public sealed class RedirectMatchingTests {
    [Theory]
    [InlineData("http://localhost/callback", "http://localhost/callback")]
    [InlineData("http://localhost/callback", "http://localhost:55062/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.1:55062/callback")]
    [InlineData("http://[::1]/callback", "http://[::1]:55062/callback")]
    [InlineData("http://localhost:33418/callback", "http://localhost:55062/callback")]
    [InlineData("http://localhost:33418/callback", "http://localhost/callback")]
    [InlineData("http://localhost/callback?a=1", "http://localhost:55062/callback?a=1")]
    [InlineData("http://localhost", "http://localhost:55062")]
    [InlineData("https://example.com/callback", "https://example.com/callback")]
    public void Accepts(string registered, string requested) => Assert.True(Client(registered).AllowsRedirect(requested));

    [Theory]
    [InlineData("http://localhost/callback", "http://localhost:55062/other")]
    [InlineData("http://localhost/callback", "http://localhost:55062/Callback")]
    [InlineData("http://localhost/callback", "http://localhost:55062/callback/")]
    [InlineData("http://localhost/callback", "http://localhost:55062/x/../callback")]
    [InlineData("http://localhost/callback", "http://localhost:55062/%63allback")]
    [InlineData("http://localhost/callback", "http://localhost:55062/callback?a=1")]
    [InlineData("http://localhost/callback?a=1", "http://localhost:55062/callback?a=2")]
    [InlineData("http://localhost/callback", "http://localhost:55062/callback#fragment")]
    [InlineData("http://localhost/callback", "http://localhost:55062/callback#")]
    [InlineData("http://localhost/callback", "http://localhost:55062/callback\n")]
    [InlineData("http://localhost/callback", "http://127.0.0.1:55062/callback")]
    [InlineData("http://127.0.0.1/callback", "http://localhost:55062/callback")]
    [InlineData("http://127.0.0.1/callback", "http://127.0.0.2:55062/callback")]
    [InlineData("http://127.0.0.1/callback", "http://[::1]:55062/callback")]
    [InlineData("http://localhost/callback", "https://localhost:55062/callback")]
    [InlineData("https://localhost/callback", "https://localhost:55062/callback")]
    [InlineData("https://localhost/callback", "http://localhost:55062/callback")]
    [InlineData("https://example.com/callback", "https://example.com:8443/callback")]
    [InlineData("http://example.com/callback", "http://example.com:55062/callback")]
    [InlineData("http://localhost/callback", "http://localhost.evil.com:1234/callback")]
    [InlineData("http://localhost/callback", "http://localhost:1234@evil.com/callback")]
    [InlineData("http://localhost/callback", "http://user@localhost:1234/callback")]
    [InlineData("http://localhost/callback", "http://localhost:1234\\@evil.com/callback")]
    [InlineData("http://localhost/callback", "http://localhost:99999/callback")]
    [InlineData("http://localhost/callback", "http://localhost:/callback")]
    public void Refuses(string registered, string requested) => Assert.False(Client(registered).AllowsRedirect(requested));

    private static OAuthClient Client(string redirectUri) => new(
        "client", null, OAuthClient.InteractiveGrants, OAuthClient.DefaultScopes,
        new[] { redirectUri }.ToFrozenSet(StringComparer.Ordinal), ClientSource.Static, null, RequiresConsent: false);
}
