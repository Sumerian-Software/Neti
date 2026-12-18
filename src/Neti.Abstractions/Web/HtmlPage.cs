using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;

namespace Neti.Abstractions.Web;

/// <summary>The few server-rendered pages outside the admin interface. Never cached, never framed, no scripts.</summary>
public static class HtmlPage {
    public static HtmlEncoder Encoder => HtmlEncoder.Default;

    /// <summary>
    /// Renders a server page. A <paramref name="script"/> path, same-origin only, is the one script the page may load; with
    /// it, <paramref name="refreshSeconds"/> applies only when scripts are off.
    /// </summary>
    public static IResult Render(
        HttpContext http, string title, string body, int status = StatusCodes.Status200OK, bool wide = false, int? refreshSeconds = null, string? script = null) {
        var headers = http.Response.Headers;
        headers.CacheControl = "no-store";
        headers.Pragma = "no-cache";
        headers.XFrameOptions = "DENY";
        var origin = $"{http.Request.Scheme}://{http.Request.Host}";
        headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
            + (script is null ? "" : $"; script-src {origin}{script}; connect-src {origin}{script[..(script.LastIndexOf('/') + 1)]}");
        headers.XContentTypeOptions = "nosniff";
        headers["Referrer-Policy"] = "no-referrer";
        var html = $$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">{{(refreshSeconds is { } every ? script is null ? $"\n            <meta http-equiv=\"refresh\" content=\"{every}\">" : $"\n            <noscript><meta http-equiv=\"refresh\" content=\"{every}\"></noscript>" : "")}}{{(script is null ? "" : $"\n            <script src=\"{Encoder.Encode(script)}\" defer></script>")}}
            <link rel="icon" type="image/svg+xml" href="/_content/Neti.Modules.Admin/favicon.svg">
            <title>{{Encoder.Encode(title)}}</title>
            <style>
              @font-face { font-family: "Neti Fira Code"; src: url("/_content/Neti.Modules.Admin/fonts/FiraCode-Regular.woff2") format("woff2"); font-weight: 400; font-display: swap; }
              @font-face { font-family: "Neti Fira Code"; src: url("/_content/Neti.Modules.Admin/fonts/FiraCode-SemiBold.woff2") format("woff2"); font-weight: 600; font-display: swap; }
              :root { --bg: #F3F4F1; --surface: #FFFFFF; --text: #1F2528; --muted: #5A6266; --line: #D5D9D4; --field: #858D86; --primary: #1D6A63; --on-primary: #FFFFFF; --error: #9E3A32; }
              @media (prefers-color-scheme: dark) { :root { --bg: #191714; --surface: #221F1B; --text: #E9E4DA; --muted: #A79F92; --line: #3A352F; --field: #786F63; --primary: #4DB6A9; --on-primary: #10201E; --error: #E2675C; } }
              body { font: 14px/1.5 "Neti Fira Code", "FiraCode Nerd Font", "Fira Code", ui-monospace, monospace; display: grid; place-items: center; min-height: 100vh; margin: 0; padding: 1.5rem 0; box-sizing: border-box; background: var(--bg); color: var(--text); }
              .frame { width: min(26rem, 92vw); }
              .frame.wide { width: min(46rem, 94vw); }
              ol.steps { list-style: none; display: flex; flex-wrap: wrap; gap: .25rem 1rem; padding: 0; margin: 0 0 1.25rem; font-size: .75rem; color: var(--muted); }
              ol.steps li::before { content: counter(step) ". "; counter-increment: step; }
              ol.steps { counter-reset: step; }
              ol.steps li.now { color: var(--text); font-weight: 600; }
              ol.steps li.done { color: var(--text); }
              input[type=radio], input[type=checkbox] { accent-color: var(--primary); }
              fieldset { border: 0; padding: 0; margin: 0 0 1rem; }
              legend { font-size: .8rem; font-weight: 600; margin-bottom: .4rem; }
              .choice { display: flex; gap: .6rem; align-items: flex-start; padding: .6rem .75rem; border: 1px solid var(--line); border-radius: 2px; margin-bottom: .5rem; font-size: .82rem; }
              .choice input { margin-top: .2rem; }
              .choice small, .hint { display: block; color: var(--muted); font-size: .75rem; margin-top: .2rem; }
              ol.guide { font-size: .82rem; color: var(--text); padding-left: 1.5em; margin: 0 0 1rem; }
              ol.guide li + li { margin-top: .35rem; }
              .ok { color: var(--text); border: 1px solid var(--line); padding: .5rem .6rem; border-radius: 2px; }
              input.copy { font-size: .78rem; }
              .copy { display: block; padding: .5rem .6rem; border: 1px solid var(--line); border-radius: 2px; font-size: .78rem; word-break: break-all; user-select: all; }
              pre.copy .keep { white-space: nowrap; }
              pre.copy { font: inherit; font-size: .78rem; white-space: pre-wrap; word-break: normal; overflow-wrap: break-word; max-height: 40vh; overflow: auto; margin: 0 0 1rem; user-select: text; }
              pre, code, input.copy, pre.copy { font-variant-ligatures: none; font-feature-settings: "calt" 0, "liga" 0; }
              pre.copy:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
              details summary { cursor: pointer; color: var(--primary); margin: .5rem 0; padding: .65rem 0; min-height: 44px; box-sizing: border-box; }
              .state { display: inline-block; margin: 0 0 .5rem; padding: .1rem .5rem; border: 1px solid var(--muted); border-radius: 2px; font-size: .72rem; font-weight: 600; letter-spacing: .06em; text-transform: uppercase; color: var(--muted); }
              .state-pending { border-color: var(--primary); color: var(--primary); }
              .button.danger { background: transparent; border-color: var(--error); color: var(--error); }
              details summary:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
              details.withdraw p { margin: .25rem 0 .5rem; }
              button.link.tall { min-height: 44px; }
              .notice { display: flex; gap: .5rem; align-items: flex-start; }
              .notice svg { flex: none; width: 1.1em; height: 1.1em; margin-top: .15em; }
              dl { display: grid; grid-template-columns: max-content 1fr; gap: .4rem 1rem; }
              dl dd { margin: 0; }
              .warn, .choice small.warn { color: #A8641C; }
              @media (prefers-color-scheme: dark) { .warn, .choice small.warn { color: #E3A33B; } }
              table.claims { width: 100%; border-collapse: collapse; font-size: .78rem; margin-bottom: 1rem; }
              table.claims td { border-top: 1px solid var(--line); padding: .35rem .4rem; vertical-align: top; word-break: break-all; }
              table.claims td:first-child { color: var(--muted); white-space: nowrap; width: 1%; }
              .links { display: flex; gap: 1.25rem; flex-wrap: wrap; align-items: baseline; font-size: .8rem; margin-top: .75rem; }
              button.link { background: none; border: 0; padding: .6rem 0; color: var(--primary); font: inherit; text-decoration: underline; text-underline-offset: 3px; cursor: pointer; }
              button.button + .links { margin-top: 1rem; }
              .brand { font-weight: 600; letter-spacing: .02em; margin: 0 0 .75rem; color: var(--text); }
              .brand span { color: var(--primary); }
              main { background: var(--surface); padding: 1.5rem; border: 1px solid var(--line); border-radius: 2px; }
              h1 { font-size: 1.05rem; font-weight: 600; margin: 0 0 .5rem; }
              p { color: var(--muted); margin: 0 0 1rem; font-size: .82rem; }
              dl { margin: 0 0 1.25rem; font-size: .82rem; } dt { color: var(--muted); } dd { margin: 0 0 .5rem; word-break: break-all; }
              label { display: block; font-size: .8rem; margin: .75rem 0 .25rem; }
              input[type=email], input[type=password], input[type=text], input[type=url], select { width: 100%; box-sizing: border-box; padding: .55rem; border: 1px solid var(--field); border-radius: 2px; font: inherit; background: var(--surface); color: var(--text); }
              code { font: inherit; font-size: .95em; }
              input:focus-visible, .button:focus-visible, a:focus-visible, button.link:focus-visible { outline: 2px solid var(--primary); outline-offset: 2px; }
              .button { display: block; box-sizing: border-box; width: 100%; margin-top: .75rem; padding: .6rem; min-height: 44px; border: 1px solid var(--primary); border-radius: 2px; background: var(--primary); color: var(--on-primary); font: inherit; font-size: .8rem; font-weight: 600; letter-spacing: .04em; text-transform: uppercase; text-align: center; text-decoration: none; cursor: pointer; }
              .secondary { background: transparent; color: var(--primary); }
              .row { display: flex; gap: .75rem; } .row .button { flex: 1; }
              .error { color: var(--error); }
              a { color: var(--primary); text-underline-offset: 3px; }
              ul.items { list-style: none; padding: 0; margin: 0 0 1rem; } ul.items li { display: flex; align-items: center; gap: .75rem; padding: .6rem 0; border-top: 1px solid var(--line); }
              ul.items li > div { flex: 1; } ul.items small { display: block; color: var(--muted); } ul.items form { margin: 0; } ul.items .button { margin: 0; padding: .4rem .8rem; width: auto; }
            </style>
            </head>
            <body><div class="frame{{(wide ? " wide" : "")}}"><p class="brand"><span>&gt;_</span> neti</p><main>{{body}}</main></div></body>
            </html>
            """;
        return Results.Content(html, "text/html; charset=utf-8", statusCode: status);
    }

    public static IResult Message(HttpContext http, string title, string message, int status) =>
        Render(http, title, $"<h1>{Encoder.Encode(title)}</h1><p>{Encoder.Encode(message)}</p>", status);

    /// <summary>A message with ways onward, each a local link.</summary>
    public static IResult Message(HttpContext http, string title, string message, int status, params (string Href, string Text)[] links) =>
        Render(http, title, $"<h1>{Encoder.Encode(title)}</h1><p>{Encoder.Encode(message)}</p>"
            + string.Concat(links.Select((l, i) => $"<a class=\"button{(i > 0 ? " secondary" : "")}\" href=\"{Encoder.Encode(l.Href)}\">{Encoder.Encode(l.Text)}</a>")), status);
}
