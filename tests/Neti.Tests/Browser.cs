using System.Net;
using System.Text.RegularExpressions;

namespace Neti.Tests;

/// <summary>One person's browser: keeps cookies, follows nothing, and reads hidden form fields.</summary>
internal sealed partial class Browser : IDisposable {
    private readonly HttpClient _http;
    private readonly Dictionary<string, string> _cookies = new(StringComparer.Ordinal);

    public Browser(Uri address) {
        _http = new HttpClient(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) { BaseAddress = address };
        // Neti's cookies are Secure, so requests arrive as if through a TLS proxy.
        _http.DefaultRequestHeaders.Add("X-Forwarded-Proto", "https");
    }

    public Task<HttpResponseMessage> GetAsync(string path) => SendAsync(new HttpRequestMessage(HttpMethod.Get, path));

    public Task<HttpResponseMessage> PostAsync(string path, Dictionary<string, string> form) =>
        SendAsync(new HttpRequestMessage(HttpMethod.Post, path) { Content = new FormUrlEncodedContent(form) });

    public static async Task<Dictionary<string, string>> HiddenFieldsAsync(HttpResponseMessage response) {
        var html = await response.Content.ReadAsStringAsync();
        return HiddenInput().Matches(html).ToDictionary(
            m => WebUtility.HtmlDecode(Name().Match(m.Value).Groups[1].Value),
            m => WebUtility.HtmlDecode(Value().Match(m.Value).Groups[1].Value), StringComparer.Ordinal);
    }

    public void Dispose() => _http.Dispose();

    private async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request) {
        using (request) {
            if (_cookies.Count > 0) {
                request.Headers.Add("Cookie", string.Join("; ", _cookies.Select(c => $"{c.Key}={c.Value}")));
            }
            var response = await _http.SendAsync(request);
            if (response.Headers.TryGetValues("Set-Cookie", out var cookies)) {
                foreach (var cookie in cookies) {
                    var pair = cookie.Split(';')[0].Split('=', 2);
                    _cookies[pair[0]] = pair[1];
                }
            }
            return response;
        }
    }

    [GeneratedRegex("<input[^>]*type=\"hidden\"[^>]*>")]
    private static partial Regex HiddenInput();

    [GeneratedRegex("name=\"([^\"]*)\"")]
    private static partial Regex Name();

    [GeneratedRegex("value=\"([^\"]*)\"")]
    private static partial Regex Value();
}
