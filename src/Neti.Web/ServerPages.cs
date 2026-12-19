using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.HttpResults;

namespace Neti.Web;

/// <summary>A local link on a server page.</summary>
public sealed record PageLink(string Href, string Text);

/// <summary>The few server-rendered pages outside the admin interface. Never cached, never framed, no inline scripts or styles.</summary>
public static class ServerPages {
    /// <summary>
    /// Renders a page component. A <paramref name="script"/> path, same-origin only, is the one script the page may load,
    /// and the page passes the same path to <see cref="ServerPage"/>.
    /// </summary>
    /// <remarks>
    /// <paramref name="formTargets"/> are places outside Neti a form's post may redirect to, such as an AI client's
    /// sign-in callback; browsers apply <c>form-action</c> to those redirects too.
    /// </remarks>
    public static IResult Render<TComponent>(HttpContext http, IReadOnlyDictionary<string, object?>? parameters = null,
        int status = StatusCodes.Status200OK, string? script = null, IEnumerable<Uri>? formTargets = null) where TComponent : IComponent {
        ArgumentNullException.ThrowIfNull(http);
        var headers = http.Response.Headers;
        headers.CacheControl = "no-store";
        headers.Pragma = "no-cache";
        headers.XFrameOptions = "DENY";
        var origin = $"{http.Request.Scheme}://{http.Request.Host}";
        var targets = string.Concat((formTargets ?? []).Select(Source).Where(s => s.Length > 0).Distinct().Select(s => " " + s));
        headers.ContentSecurityPolicy = "default-src 'none'; style-src 'self'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'" + targets
            + (script is null ? "" : $"; script-src {origin}{script}; connect-src {origin}{script[..(script.LastIndexOf('/') + 1)]}");
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        return new RazorComponentResult<TComponent>(parameters ?? new Dictionary<string, object?>()) { StatusCode = status };
    }

    private static string Source(Uri target) => target.Scheme is "http" or "https"
        ? target.GetLeftPart(UriPartial.Authority)
        : target.Scheme.All(c => char.IsAsciiLetterOrDigit(c) || c is '+' or '-' or '.') ? target.Scheme + ":" : "";

    /// <summary>A page with a heading, one message and, optionally, ways onward.</summary>
    public static IResult Message(HttpContext http, string title, string message, int status, params PageLink[] links) =>
        Render<MessagePage>(http, new Dictionary<string, object?> {
            [nameof(MessagePage.Title)] = title,
            [nameof(MessagePage.Message)] = message,
            [nameof(MessagePage.Links)] = links,
        }, status);
}
