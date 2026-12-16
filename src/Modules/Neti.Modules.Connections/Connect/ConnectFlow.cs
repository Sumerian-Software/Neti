using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Http;
using Neti.Abstractions.Audit;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Registry.Contracts;

namespace Neti.Modules.Connections;

/// <summary>What the connect slices share: the flow cookie, the signed-in subject and the failure page.</summary>
internal static class ConnectFlow {
    public const string FlowCookie = "neti.connect";
    public const string FlowPurpose = "neti.connections.flow";

    public sealed record Flow(
        string State, string Verifier, Guid ServerId, string Subject, string Issuer, string ClientId, DateTimeOffset ExpiresAt);

    public static async Task<McpServerInfo?> FindAsync(IMcpServerDirectory directory, string name, CancellationToken ct) =>
        (await directory.ListAsync(ct).ConfigureAwait(false)).FirstOrDefault(s => s.Name == name && s.Enabled && s.Auth.Mode == McpAuthMode.OAuth);

    public static Flow? ReadFlow(HttpContext http, IDataProtectionProvider dataProtection) {
        if (!http.Request.Cookies.TryGetValue(FlowCookie, out var value) || value is null) {
            return null;
        }
        try {
            return JsonSerializer.Deserialize<Flow>(dataProtection.CreateProtector(FlowPurpose).Unprotect(value));
        } catch (Exception ex) when (ex is CryptographicException or JsonException) {
            return null;
        }
    }

    public static string Subject(HttpContext http) =>
        http.User.FindFirst(NetiClaims.Subject)?.Value ?? throw new InvalidOperationException("Account pages require a signed-in user.");

    public static string Unreachable(Exception ex) => $"The authorization server could not be reached ({Trim(ex.GetBaseException().Message)}).";

    public static string Trim(string? value) => value is null ? "" : value.Length > 200 ? value[..200] : value;

    public static async Task<IResult> FailedAsync(
        HttpContext http, IAuditWriter audit, McpServerInfo server, string reason, AuditOutcome outcome = AuditOutcome.Failure) {
        await audit.WriteAsync(new AuditEvent {
            Action = "connections.connect.failed",
            Outcome = outcome,
            Actor = http.User.FindFirst(NetiClaims.Subject)?.Value,
            ActorName = http.User.FindFirst(NetiClaims.Name)?.Value,
            Target = server.Name,
            Reason = reason,
        }, http.RequestAborted).ConfigureAwait(false);
        return HtmlPage.Render(http, "Connection failed", $"""
            <h1>Could not connect {HtmlEncoder.Default.Encode(server.DisplayName ?? server.Name)}</h1>
            <p>{HtmlEncoder.Default.Encode(reason)}</p>
            <a class="button secondary" href="{ConnectionUrls.Area}">Your connections</a>
            """, outcome == AuditOutcome.Denied ? StatusCodes.Status400BadRequest : StatusCodes.Status502BadGateway);
    }
}
