using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Http;

namespace Neti.Abstractions.Web;

/// <summary>
/// The antiforgery middleware only records its result; endpoints that never bind the form run even when it failed.
/// Endpoints that change state check it themselves.
/// </summary>
public static class AntiforgeryCheck {
    public static async ValueTask<bool> IsValidAsync(HttpContext http, IAntiforgery antiforgery) =>
        http.Features.Get<IAntiforgeryValidationFeature>() is { } feature
            ? feature.IsValid
            : await antiforgery.IsRequestValidAsync(http).ConfigureAwait(false);
}
