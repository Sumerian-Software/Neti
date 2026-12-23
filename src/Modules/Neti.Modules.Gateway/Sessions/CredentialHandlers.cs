using System.Net;
using System.Net.Http.Headers;

namespace Neti.Modules.Gateway;

/// <summary>
/// Adds a user's own token to every request of their backend session, and retries once with a fresh one on 401.
/// Never follows redirects, and never sends the token anywhere but the server's own origin.
/// </summary>
#pragma warning disable CA2000 // A DelegatingHandler disposes its inner handler.
internal sealed class UserBearerHandler(Uri server, Func<string?, CancellationToken, ValueTask<string?>> token)
    : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) {
#pragma warning restore CA2000
    private readonly string _origin = server.GetLeftPart(UriPartial.Authority);

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        if (request.RequestUri is not { IsAbsoluteUri: true } uri
            || !string.Equals(uri.GetLeftPart(UriPartial.Authority), _origin, StringComparison.OrdinalIgnoreCase)) {
            throw new HttpRequestException("Refusing to send a user's token outside the server's origin.");
        }
        var current = await token(null, cancellationToken).ConfigureAwait(false) ?? throw new ConnectionRequiredException();
        if (request.Content is not null) {
            await request.Content.LoadIntoBufferAsync(cancellationToken).ConfigureAwait(false);
        }
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", current);
        var response = await base.SendAsync(request, cancellationToken).ConfigureAwait(false);
        if (response.StatusCode != HttpStatusCode.Unauthorized) {
            return response;
        }
        var next = await token(current, cancellationToken).ConfigureAwait(false);
        if (next is null || next == current) {
            return response;
        }
        response.Dispose();
#pragma warning disable CA2000 // The response keeps a reference to its request; both go when the caller disposes the response.
        var retry = await CloneAsync(request, cancellationToken).ConfigureAwait(false);
#pragma warning restore CA2000
        retry.Headers.Authorization = new AuthenticationHeaderValue("Bearer", next);
        return await base.SendAsync(retry, cancellationToken).ConfigureAwait(false);
    }

    private static async Task<HttpRequestMessage> CloneAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        var clone = new HttpRequestMessage(request.Method, request.RequestUri) { Version = request.Version, VersionPolicy = request.VersionPolicy };
        foreach (var header in request.Headers) {
            clone.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }
        if (request.Content is not null) {
            var content = new ByteArrayContent(await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false));
            foreach (var header in request.Content.Headers) {
                content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
            clone.Content = content;
        }
        return clone;
    }
}

/// <summary>The user has no usable connection to the server.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032:Implement standard exception constructors", Justification = "Internal signal.")]
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class ConnectionRequiredException() : Exception("The user has no usable connection to this server.");

/// <summary>Neti couldn't sign in to the server with its client id and secret.</summary>
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1032:Implement standard exception constructors", Justification = "Internal signal.")]
[System.Diagnostics.CodeAnalysis.SuppressMessage("Design", "CA1064:Exceptions should be public", Justification = "Never leaves the module.")]
internal sealed class ServerSignInException(string? reason) : Exception($"Neti couldn't sign in to this server: {reason}");

/// <summary>Adds a server's shared API key to every request, only for the server's own origin, never following redirects.</summary>
#pragma warning disable CA2000 // A DelegatingHandler disposes its inner handler.
internal sealed class ApiKeyHandler(Uri server, string header, string value)
    : DelegatingHandler(new SocketsHttpHandler { AllowAutoRedirect = false, UseCookies = false }) {
#pragma warning restore CA2000
    private readonly string _origin = server.GetLeftPart(UriPartial.Authority);

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) {
        if (request.RequestUri is not { IsAbsoluteUri: true } uri
            || !string.Equals(uri.GetLeftPart(UriPartial.Authority), _origin, StringComparison.OrdinalIgnoreCase)) {
            throw new HttpRequestException("Refusing to send the server's API key outside its origin.");
        }
        request.Headers.Remove(header);
        request.Headers.TryAddWithoutValidation(header, value);
        return base.SendAsync(request, cancellationToken);
    }
}
