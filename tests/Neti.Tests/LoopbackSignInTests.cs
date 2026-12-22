using System.Buffers.Text;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.WebUtilities;
using Xunit;

namespace Neti.Tests;

public sealed class LoopbackSignInTests(NetiFixture neti) : IClassFixture<NetiFixture> {
    private const string Verifier = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJ";

    [Theory]
    [InlineData("http://localhost:55062/callback")]
    [InlineData("http://127.0.0.1:55062/callback")]
    public async Task Signs_in_on_a_dynamic_loopback_port(string redirectUri) {
        using var browser = new Browser(neti.Address);
        var code = await SignInAsync(browser, redirectUri);

        using var response = await RedeemAsync(browser, code, redirectUri);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var tokens = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.StartsWith("neti_at_", tokens.RootElement.GetProperty("access_token").GetString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://localhost:55063/callback")]
    [InlineData("http://localhost/callback")]
    public async Task Token_refuses_a_different_port_from_authorize(string redirectUri) {
        using var browser = new Browser(neti.Address);
        var code = await SignInAsync(browser, "http://localhost:55062/callback");

        using var response = await RedeemAsync(browser, code, redirectUri);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var error = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("invalid_grant", error.RootElement.GetProperty("error").GetString());
        Assert.Contains("redirect_uri", error.RootElement.GetProperty("error_description").GetString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("http://localhost:55062/other")]
    [InlineData("https://localhost:55062/callback")]
    [InlineData("http://localhost.evil.com:1234/callback")]
    [InlineData("http://localhost:1234@evil.com/callback")]
    public async Task Authorize_refuses_an_unregistered_redirect(string redirectUri) {
        using var browser = new Browser(neti.Address);

        using var response = await browser.GetAsync(AuthorizeUrl(redirectUri));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Contains("redirect_uri is not registered", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    private static async Task<string> SignInAsync(Browser browser, string redirectUri) {
        using var signIn = await browser.GetAsync(AuthorizeUrl(redirectUri));
        Assert.Equal(HttpStatusCode.OK, signIn.StatusCode);
        var form = await Browser.HiddenFieldsAsync(signIn);
        form["dev_email"] = $"{Guid.NewGuid():N}@example.com";
        form["dev_password"] = NetiFixture.Passphrase;

        using var signedIn = await browser.PostAsync("/authorize/dev", form);
        Assert.Equal(HttpStatusCode.Redirect, signedIn.StatusCode);

        using var consent = await browser.GetAsync(signedIn.Headers.Location!.OriginalString);
        Assert.Equal(HttpStatusCode.OK, consent.StatusCode);
        var decision = await Browser.HiddenFieldsAsync(consent);
        decision["decision"] = "allow";

        using var allowed = await browser.PostAsync("/authorize/consent", decision);
        Assert.Equal(HttpStatusCode.Redirect, allowed.StatusCode);
        var location = allowed.Headers.Location!;
        Assert.StartsWith(redirectUri + "?", location.OriginalString, StringComparison.Ordinal);
        var query = QueryHelpers.ParseQuery(location.Query);
        Assert.Equal("state-1", query["state"]);
        return query["code"].ToString();
    }

    private static Task<HttpResponseMessage> RedeemAsync(Browser browser, string code, string redirectUri) =>
        browser.PostAsync("/token", new Dictionary<string, string> {
            ["grant_type"] = "authorization_code",
            ["client_id"] = NetiFixture.ClientId,
            ["code"] = code,
            ["code_verifier"] = Verifier,
            ["redirect_uri"] = redirectUri,
        });

    private static string AuthorizeUrl(string redirectUri) => QueryHelpers.AddQueryString("/authorize", new Dictionary<string, string?> {
        ["response_type"] = "code",
        ["client_id"] = NetiFixture.ClientId,
        ["redirect_uri"] = redirectUri,
        ["state"] = "state-1",
        ["code_challenge"] = Base64Url.EncodeToString(SHA256.HashData(Encoding.ASCII.GetBytes(Verifier))),
        ["code_challenge_method"] = "S256",
    });
}
