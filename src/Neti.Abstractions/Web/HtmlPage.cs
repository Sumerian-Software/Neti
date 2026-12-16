using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Http;

namespace Neti.Abstractions.Web;

/// <summary>The few server-rendered pages outside the admin interface. Never cached, never framed, no scripts.</summary>
public static class HtmlPage {
    public static HtmlEncoder Encoder => HtmlEncoder.Default;

    public static IResult Render(HttpContext http, string title, string body, int status = StatusCodes.Status200OK) {
        var headers = http.Response.Headers;
        headers.CacheControl = "no-store";
        headers.Pragma = "no-cache";
        headers.XFrameOptions = "DENY";
        headers.ContentSecurityPolicy = "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'";
        headers["Referrer-Policy"] = "no-referrer";
        var html = $$"""
            <!DOCTYPE html>
            <html lang="en">
            <head>
            <meta charset="utf-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>{{Encoder.Encode(title)}}</title>
            <style>
              body { font: 16px system-ui, sans-serif; display: grid; place-items: center; min-height: 100vh; margin: 0; background: #f4f4f5; color: #18181b; }
              main { background: #fff; padding: 2rem; border-radius: 12px; box-shadow: 0 1px 3px #0002; width: min(24rem, 90vw); }
              h1 { font-size: 1.25rem; margin: 0 0 .5rem; }
              p { color: #52525b; margin: 0 0 1rem; font-size: .925rem; line-height: 1.4; }
              dl { margin: 0 0 1.25rem; font-size: .9rem; } dt { color: #71717a; } dd { margin: 0 0 .5rem; word-break: break-all; }
              label { display: block; font-size: .85rem; margin: .75rem 0 .25rem; }
              input[type=email], input[type=password] { width: 100%; box-sizing: border-box; padding: .6rem; border: 1px solid #ccc; border-radius: 8px; font: inherit; }
              .button { display: block; box-sizing: border-box; width: 100%; margin-top: .75rem; padding: .7rem; border: 0; border-radius: 8px; background: #18181b; color: #fff; font: inherit; text-align: center; text-decoration: none; cursor: pointer; }
              .secondary { background: #e4e4e7; color: #18181b; }
              .row { display: flex; gap: .75rem; } .row .button { flex: 1; }
              .error { color: #b91c1c; }
              ul.items { list-style: none; padding: 0; margin: 0 0 1rem; } ul.items li { display: flex; align-items: center; gap: .75rem; padding: .6rem 0; border-top: 1px solid #e4e4e7; }
              ul.items li > div { flex: 1; } ul.items small { display: block; color: #71717a; } ul.items form { margin: 0; } ul.items .button { margin: 0; padding: .4rem .8rem; width: auto; }
            </style>
            </head>
            <body><main>{{body}}</main></body>
            </html>
            """;
        return Results.Content(html, "text/html; charset=utf-8", statusCode: status);
    }

    public static IResult Message(HttpContext http, string title, string message, int status) =>
        Render(http, title, $"<h1>{Encoder.Encode(title)}</h1><p>{Encoder.Encode(message)}</p>", status);
}
