using Neti.Web;
using System.Buffers.Text;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.AspNetCore.Routing;
using Microsoft.AspNetCore.WebUtilities;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Neti.Abstractions.Audit;

namespace Neti.Modules.Auth;

/// <summary>
/// The authorization endpoint. The request is validated, the person signs in with an upstream provider, Neti applies
/// that provider's allow rules, asks for consent when the client needs it, and answers with a single-use code.
/// The request rides through the upstream sign-in in the encrypted properties of the external cookie.
/// </summary>
internal static class Authorize {
    public static void Map(IEndpointRouteBuilder endpoints, bool devSignIn) {
        endpoints.MapGet(Path, StartAsync).AllowAnonymous().RequireRateLimiting(AuthModule.RateLimitPolicy);
        endpoints.MapGet(CompletePath, CompleteAsync).AllowAnonymous().RequireRateLimiting(AuthModule.RateLimitPolicy);
        AuthModule.FormPost(endpoints.MapPost(ConsentPath, ConsentAsync));
        if (devSignIn) {
            AuthModule.FormPost(endpoints.MapPost(DevPath, DevSignInAsync));
        }
    }

    public const string Path = "/authorize";
    public const string CompletePath = "/authorize/complete";
    public const string ConsentPath = "/authorize/consent";
    public const string DevPath = "/authorize/dev";
    private static readonly TimeSpan CodeLifetime = TimeSpan.FromMinutes(1);

    private const string ClientIdItem = "neti.client_id";
    private const string RedirectUriItem = "neti.redirect_uri";
    private const string StateItem = "neti.state";
    private const string ChallengeItem = "neti.code_challenge";
    private const string ScopeItem = "neti.scope";
    private const string ProviderItem = "neti.provider";
    private const string FlowItem = "neti.flow";

    private static readonly string[] RequestFields =
        ["response_type", "client_id", "redirect_uri", "state", "code_challenge", "code_challenge_method", "scope", "resource"];

    private sealed record AuthorizationRequest(
        OAuthClient Client, string RedirectUri, string? State, string CodeChallenge, IReadOnlyList<string> Scopes);

    private sealed record ResumedFlow(
        AuthorizationRequest Request, IdentityProvider Provider, SignedInUser User, string FlowId);

    public static async Task<IResult> StartAsync(
        HttpContext http, ClientResolver clients, ProviderRegistry providers, IAuditWriter audit, IOptions<AuthOptions> options) {
        var (request, failure) = await ValidateAsync(http, key => http.Request.Query[key], clients, audit, options.Value)
            .ConfigureAwait(false);
        if (request is null) {
            return failure!;
        }

        if (!await http.RequestServices.GetRequiredService<AccessQueries>().HasOwnerAsync(http.RequestAborted).ConfigureAwait(false)) {
            return ServerPages.Message(http, "Neti isn't set up yet",
                "Nobody can sign in until an administrator finishes first-time setup. Try again once Neti is set up.", StatusCodes.Status503ServiceUnavailable);
        }
        string? idp = http.Request.Query["idp"];
        var provider = idp is not null ? providers.Find(idp) : providers.All.Count == 1 ? providers.All[0] : null;
        if (provider is null) {
            return providers.All.Count switch {
                0 => ServerPages.Message(http, "Sign-in unavailable", "No sign-in provider is configured.", StatusCodes.Status503ServiceUnavailable),
                _ when idp is not null => ServerPages.Message(http, "Unknown provider", "That sign-in provider does not exist.", StatusCodes.Status400BadRequest),
                _ => SignInPages.Chooser(http, providers.All, Path),
            };
        }
        if (provider.IsDev) {
            return SignInPages.DevSignIn(http, RequestValues(key => http.Request.Query[key]), email: null, error: null);
        }
        return Results.Challenge(Properties(request, provider), [provider.Scheme]);
    }

    public static async Task<IResult> DevSignInAsync(
        HttpContext http, ClientResolver clients, ProviderRegistry providers, IAuditWriter audit,
        IOptions<AuthOptions> options, IOptions<DevSignInOptions> dev, IAntiforgery antiforgery) {
        if (providers.Find(IdentityProvider.DevName) is not { } provider || !http.Request.HasFormContentType) {
            return Results.NotFound();
        }
        if (!await AntiforgeryCheck.IsValidAsync(http, antiforgery).ConfigureAwait(false)) {
            return ServerPages.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var (request, failure) = await ValidateAsync(http, key => form[key], clients, audit, options.Value).ConfigureAwait(false);
        if (request is null) {
            return failure!;
        }

        string? email = form["dev_email"];
        string? password = form["dev_password"];
        if (string.IsNullOrWhiteSpace(email) || !email.Contains('@', StringComparison.Ordinal) || email.Length > 254) {
            return SignInPages.DevSignIn(http, RequestValues(key => form[key]), email, "Enter an email address.");
        }
        if (password is null || !Matches(password, dev.Value.Password)) {
            await audit.WriteAsync(new AuditEvent {
                Action = "auth.authorize.denied",
                Outcome = AuditOutcome.Denied,
                ActorName = email,
                ClientId = request.Client.ClientId,
                Target = provider.Name,
                Reason = "dev_password_mismatch",
            }, http.RequestAborted).ConfigureAwait(false);
            return SignInPages.DevSignIn(http, RequestValues(key => form[key]), email, "Wrong passphrase.");
        }

        var normalized = email.Trim().ToLowerInvariant();
        var identity = new ClaimsIdentity(
            [new Claim("sub", normalized), new Claim("name", normalized), new Claim("email", normalized)],
            IdentityProvider.DevName);
        await http.SignInAsync(ProviderSchemes.ExternalScheme, new ClaimsPrincipal(identity), Properties(request, provider))
            .ConfigureAwait(false);
        return Results.Redirect(CompletePath);
    }

    public static async Task<IResult> CompleteAsync(
        HttpContext http, ClientResolver clients, ProviderRegistry providers, ITokenStore store, IAuditWriter audit,
        TimeProvider time, IOptions<AuthOptions> options) {
        var (flow, failure) = await ResumeAsync(http, clients, providers, audit, options.Value).ConfigureAwait(false);
        if (flow is null) {
            return failure!;
        }
        var request = flow.Request;
        if (request.Client.RequiresConsent
            && !await store.HasConsentAsync(flow.User.Subject, request.Client.ClientId, http.RequestAborted).ConfigureAwait(false)) {
            return SignInPages.Consent(http, request.Client, flow.User, new Uri(request.RedirectUri), request.Scopes, flow.FlowId);
        }
        return await FinishAsync(http, flow, store, audit, time, options.Value).ConfigureAwait(false);
    }

    public static async Task<IResult> ConsentAsync(
        HttpContext http, ClientResolver clients, ProviderRegistry providers, ITokenStore store, IAuditWriter audit,
        TimeProvider time, IOptions<AuthOptions> options) {
        if (!http.Request.HasFormContentType) {
            return Results.BadRequest();
        }
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var (flow, failure) = await ResumeAsync(http, clients, providers, audit, options.Value).ConfigureAwait(false);
        if (flow is null) {
            return failure!;
        }
        if (!Matches(form["flow"].ToString(), flow.FlowId)) {
            await Denied(audit, flow.Request.Client.ClientId, "consent_flow_mismatch", http.RequestAborted).ConfigureAwait(false);
            await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
            return ServerPages.Message(http, "Sign-in expired", "Start again from the application.", StatusCodes.Status400BadRequest);
        }

        var request = flow.Request;
        var allowed = string.Equals(form["decision"], "allow", StringComparison.Ordinal);
        await audit.WriteAsync(new AuditEvent {
            Action = allowed ? "auth.consent.granted" : "auth.consent.denied",
            Outcome = allowed ? AuditOutcome.Success : AuditOutcome.Denied,
            Actor = flow.User.Subject,
            ActorName = flow.User.Name,
            ClientId = request.Client.ClientId,
            Target = request.Client.DisplayName,
        }, http.RequestAborted).ConfigureAwait(false);
        if (!allowed) {
            await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
            return RedirectWithError(request.RedirectUri, request.State, "access_denied", "the user denied access", options.Value.IssuerId);
        }

        await store.StoreConsentAsync(flow.User.Subject, request.Client.ClientId, options.Value.ConsentLifetime, http.RequestAborted)
            .ConfigureAwait(false);
        return await FinishAsync(http, flow, store, audit, time, options.Value).ConfigureAwait(false);
    }

    private static AuthenticationProperties Properties(AuthorizationRequest request, IdentityProvider provider) {
        var properties = new AuthenticationProperties { RedirectUri = CompletePath };
        properties.Items[ClientIdItem] = request.Client.ClientId;
        properties.Items[RedirectUriItem] = request.RedirectUri;
        properties.Items[StateItem] = request.State;
        properties.Items[ChallengeItem] = request.CodeChallenge;
        properties.Items[ScopeItem] = string.Join(' ', request.Scopes);
        properties.Items[ProviderItem] = provider.Name;
        properties.Items[FlowItem] = Base64Url.EncodeToString(RandomNumberGenerator.GetBytes(24));
        return properties;
    }

    /// <summary>Picks the flow back up from the external cookie: the client again, then the provider's allow rules.</summary>
    private static async Task<(ResumedFlow? Flow, IResult? Failure)> ResumeAsync(
        HttpContext http, ClientResolver clients, ProviderRegistry providers, IAuditWriter audit, AuthOptions options) {
        var ct = http.RequestAborted;
        var external = await http.AuthenticateAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        var props = external.Properties;
        var client = props is null ? null : await clients.FindAsync(props.GetString(ClientIdItem), ct).ConfigureAwait(false);
        var missing = !external.Succeeded || props is null ? "no sign-in in progress in this browser"
            : providers.Find(props.GetString(ProviderItem)) is null ? "unknown identity provider"
            : props.GetString(RedirectUriItem) is null || props.GetString(ChallengeItem) is null || props.GetString(FlowItem) is null ? "sign-in details missing"
            : client is null ? "unknown client"
            : !client.AllowsRedirect(props.GetString(RedirectUriItem)!) ? "redirect URI no longer registered for the client"
            : null;
        if (missing is not null) {
            await Denied(audit, null, $"sign_in_incomplete: {missing}", ct).ConfigureAwait(false);
            await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
            return (null, ServerPages.Message(http, "Sign-in did not complete",
                missing == "no sign-in in progress in this browser"
                    ? "This sign-in was already finished, perhaps in another tab, or it took too long. Go back to your AI client: if it's connected, you're done; if it's still waiting, start the sign-in again from there."
                    : "Start again from your AI client.",
                StatusCodes.Status400BadRequest));
        }
        var provider = providers.Find(props!.GetString(ProviderItem))!;
        var redirectUri = props.GetString(RedirectUriItem)!;
        var challenge = props.GetString(ChallengeItem)!;
        var flowId = props.GetString(FlowItem)!;
        var resumed = client!;

        var state = props.GetString(StateItem);
        var scopes = (props.GetString(ScopeItem) ?? AuthOptions.McpScope).Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var request = new AuthorizationRequest(resumed, redirectUri, state, challenge, scopes);

        var (user, refusal) = provider.Admit(external.Principal!);
        if (user is null) {
            await audit.WriteAsync(new AuditEvent {
                Action = "auth.authorize.denied",
                Outcome = AuditOutcome.Denied,
                ClientId = resumed.ClientId,
                Target = provider.Name,
                Reason = refusal,
            }, ct).ConfigureAwait(false);
            await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
            return (null, RedirectWithError(redirectUri, state, "access_denied", "this account may not sign in", options.IssuerId));
        }
        await SignIns.RecordAsync(http, provider, user, external.Principal!).ConfigureAwait(false);
        return (new ResumedFlow(request, provider, user, flowId), null);
    }

    private static async Task<IResult> FinishAsync(
        HttpContext http, ResumedFlow flow, ITokenStore store, IAuditWriter audit, TimeProvider time, AuthOptions options) {
        var ct = http.RequestAborted;
        await http.SignOutAsync(ProviderSchemes.ExternalScheme).ConfigureAwait(false);
        var request = flow.Request;
        var code = TokenIssuer.NewToken("neti_ac_");
        await store.StoreCodeAsync(TokenHash.Compute(code), new AuthorizationCodeGrant(
            flow.User.Subject, request.Client.ClientId, new Uri(request.RedirectUri), request.CodeChallenge, request.Scopes,
            options.McpResource, time.GetUtcNow() + CodeLifetime, flow.User.Name), ct).ConfigureAwait(false);

        await audit.WriteAsync(new AuditEvent {
            Action = "auth.authorize",
            Outcome = AuditOutcome.Success,
            Actor = flow.User.Subject,
            ActorName = flow.User.Name,
            ClientId = request.Client.ClientId,
            Target = flow.Provider.Name,
        }, ct).ConfigureAwait(false);

        var query = new Dictionary<string, string?> { ["code"] = code, ["iss"] = options.IssuerId };
        if (request.State is not null) {
            query["state"] = request.State;
        }
        return Results.Redirect(QueryHelpers.AddQueryString(request.RedirectUri, query));
    }

    private static async Task<(AuthorizationRequest? Request, IResult? Failure)> ValidateAsync(
        HttpContext http, Func<string, StringValues> get, ClientResolver clients, IAuditWriter audit, AuthOptions options) {
        var ct = http.RequestAborted;
        string? clientId = get("client_id");
        string? redirectUri = get("redirect_uri");

        // Without a known client and an exact registered redirect URI there is nowhere safe to send an error.
        var found = await clients.LookUpAsync(clientId, ct).ConfigureAwait(false);
        if (found.Client is not { } client || !client.GrantTypes.Contains(GrantTypes.AuthorizationCode)) {
            await Denied(audit, clientId, found.Refusal is null ? "unknown_client" : $"unknown_client: {found.Refusal}", ct).ConfigureAwait(false);
            return (null, ServerPages.Message(http, "Unknown application", "This application is not known to Neti.",
                StatusCodes.Status400BadRequest));
        }
        if (string.IsNullOrEmpty(redirectUri) || !client.AllowsRedirect(redirectUri)) {
            await Denied(audit, clientId, "redirect_uri_not_registered", ct).ConfigureAwait(false);
            return (null, ServerPages.Message(http, "Invalid redirect", "redirect_uri is not registered for this application.",
                StatusCodes.Status400BadRequest));
        }

        string? state = get("state");
        async Task<(AuthorizationRequest?, IResult?)> Fail(string error, string description) {
            await Denied(audit, clientId, error, ct).ConfigureAwait(false);
            return (null, RedirectWithError(redirectUri, state, error, description, options.IssuerId));
        }

        if (!string.Equals(get("response_type"), "code", StringComparison.Ordinal)) {
            return await Fail("unsupported_response_type", "response_type must be code").ConfigureAwait(false);
        }
        string? challenge = get("code_challenge");
        if (string.IsNullOrEmpty(challenge) || !string.Equals(get("code_challenge_method"), "S256", StringComparison.Ordinal)) {
            return await Fail("invalid_request", "PKCE with code_challenge_method=S256 is required").ConfigureAwait(false);
        }
        if (get("resource") is { Count: > 0 } resources && (resources.Count > 1 || !options.IsMcpResource(resources[0]!))) {
            return await Fail("invalid_target", "resource must be this server's MCP endpoint").ConfigureAwait(false);
        }
        if (!Scopes.TryNarrow(get("scope"), client.Scopes, out var scopes)) {
            return await Fail("invalid_scope", "requested scope is not allowed for this client").ConfigureAwait(false);
        }
        return (new AuthorizationRequest(client, redirectUri, state, challenge, scopes), null);
    }

    private static Dictionary<string, string?> RequestValues(Func<string, StringValues> get) =>
        RequestFields.ToDictionary(f => f, f => (string?)get(f), StringComparer.Ordinal);

    private static bool Matches(string supplied, string expected) =>
        CryptographicOperations.FixedTimeEquals(
            SHA256.HashData(Encoding.UTF8.GetBytes(supplied)), SHA256.HashData(Encoding.UTF8.GetBytes(expected)));

    private static IResult RedirectWithError(string redirectUri, string? state, string error, string description, string issuer) {
        var query = new Dictionary<string, string?> {
            ["error"] = error,
            ["error_description"] = description,
            ["iss"] = issuer,
        };
        if (state is not null) {
            query["state"] = state;
        }
        return Results.Redirect(QueryHelpers.AddQueryString(redirectUri, query));
    }

    private static ValueTask Denied(IAuditWriter audit, string? clientId, string reason, CancellationToken ct) =>
        audit.WriteAsync(new AuditEvent {
            Action = "auth.authorize.denied",
            Outcome = AuditOutcome.Denied,
            ClientId = clientId,
            Reason = reason,
        }, ct);
}
