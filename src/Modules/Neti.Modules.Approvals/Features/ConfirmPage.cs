using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Neti.Abstractions.Security;
using Neti.Abstractions.Web;
using Neti.Modules.Approvals.Contracts;
using Wolverine;

namespace Neti.Modules.Approvals;

/// <summary>Where a technician confirms or cancels one of their own high-impact calls, when their AI client can't show a button.</summary>
internal static class ConfirmPage {
    public const string Path = "/account/approvals";
    internal const string StatePolicy = "neti.approvals.state";
    private const string ScriptPath = "/account/approvals/status.js";

    // Polls the request's state while it waits, so the page keeps the reader's focus and selection, and reloads once it changes.
    private const string StatusScript = """
        (() => {
          const walker = document.createTreeWalker(document.querySelector('main') ?? document.body, NodeFilter.SHOW_TEXT);
          const utc = /(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}) UTC/g;
          for (let node = walker.nextNode(); node; node = walker.nextNode()) {
            if (node.parentElement?.closest('pre, input, script')) continue;
            node.nodeValue = node.nodeValue.replace(utc, (all, y, mo, d, h, mi) => {
              const local = new Date(Date.UTC(+y, +mo - 1, +d, +h, +mi));
              return local.toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
            });
          }
          const root = document.querySelector('[data-state-url]');
          if (!root) return;
          const live = document.getElementById('approval-live');
          document.querySelectorAll('[data-copy]').forEach(button => button.addEventListener('click', async () => {
            const input = document.getElementById(button.dataset.copy);
            input.select();
            try { await navigator.clipboard.writeText(input.value); } catch { document.execCommand('copy'); }
            button.textContent = 'Copied';
          }));
          if (root.dataset.state !== 'Pending') return;
          const poll = async () => {
            try {
              const response = await fetch(root.dataset.stateUrl, { credentials: 'same-origin', cache: 'no-store' });
              if (response.ok) {
                const state = (await response.json()).state;
                if (state !== root.dataset.state) { location.reload(); return; }
                live.textContent = 'Still waiting for an approver. Checked at ' + new Date().toLocaleTimeString() + '.';
              }
            } catch { }
            setTimeout(poll, 10000);
          };
          setTimeout(poll, 10000);
        })();
        """;

    public static void Map(IEndpointRouteBuilder endpoints) {
        endpoints.MapGet(Path + "/{id:guid}", ShowAsync).RequireAuthorization(NetiAuthorization.AccountPolicy).ExcludeFromDescription();
        endpoints.MapGet(Path + "/{id:guid}/state", StateAsync).RequireAuthorization(NetiAuthorization.AccountPolicy).RequireRateLimiting(StatePolicy)
            .ExcludeFromDescription();
        endpoints.MapGet(ScriptPath, (HttpContext http) => {
            http.Response.Headers.XContentTypeOptions = "nosniff";
            return Results.Text(StatusScript, "text/javascript; charset=utf-8");
        }).AllowAnonymous().ExcludeFromDescription();
        endpoints.MapPost(Path + "/{id:guid}", DecideAsync).RequireAuthorization(NetiAuthorization.AccountPolicy)
            .WithMetadata(new RequireAntiforgeryTokenAttribute()).ExcludeFromDescription();
    }

    private static async Task<IResult> ShowAsync(Guid id, HttpContext http, IMessageBus bus, IAntiforgery antiforgery, ApprovalLinks links) {
        var subject = http.User.FindFirst(NetiClaims.Subject)?.Value;
        var approval = (await bus.InvokeAsync<ApprovalDetail>(new GetApproval(id), http.RequestAborted).ConfigureAwait(false)).Approval;
        if (approval is null || approval.Subject != subject) {
            return HtmlPage.Message(http, "Not found", "There's no request of yours with this link.", StatusCodes.Status404NotFound);
        }
        var e = HtmlPage.Encoder;
        if (approval.Tier != ApprovalTier.Requester || approval.State != ApprovalState.Pending || approval.ExpiresAt <= DateTimeOffset.UtcNow) {
            var counts = await bus.InvokeAsync<PendingApprovalCounts>(new CountPendingApprovals(), http.RequestAborted).ConfigureAwait(false);
            return Status(http, approval, counts.DeliveringChannels > 0, antiforgery, links.Review(approval.Id));
        }
        var tokens = antiforgery.GetAndStoreTokens(http);
        return HtmlPage.Render(http, "Confirm a tool call", $$"""
            <h1>Confirm {{e.Encode(approval.Server)}}__{{e.Encode(approval.Tool)}}</h1>
            <p class="warn notice">{{WarningIcon}}<span>{{e.Encode(Capitalize(string.Join("; ", approval.Reasons)))}}.</span></p>
            {{(approval.Client is null ? "" : $"<p>Client: <b>{e.Encode(approval.Client)}</b></p>")}}
            <p>Requested {{approval.RequestedAt.UtcDateTime:yyyy-MM-dd HH:mm}} UTC{{(approval.ClientName is null ? "" : $" from {e.Encode(approval.ClientName)}")}}. Confirm it before {{Utc(approval.ExpiresAt)}}; it runs once, with exactly these arguments:</p>
            <pre class="copy">{{TextBreaks.Html(Pretty(approval.ArgumentsJson), e)}}</pre>
            <form method="post">
              <input type="hidden" name="{{e.Encode(tokens.FormFieldName)}}" value="{{e.Encode(tokens.RequestToken ?? "")}}">
              <button class="button" type="submit" name="decision" value="confirm">Confirm and allow this call</button>
              <div class="links"><button class="link tall" type="submit" name="decision" value="cancel">Cancel the call</button></div>
            </form>
            """, wide: true);
    }

    private static async Task<IResult> DecideAsync(Guid id, HttpContext http, IMessageBus bus, IAntiforgery antiforgery) {
        if (!await AntiforgeryCheck.IsValidAsync(http, antiforgery).ConfigureAwait(false)) {
            return HtmlPage.Message(http, "Request refused", "Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var subject = http.User.FindFirst(NetiClaims.Subject)?.Value;
        var form = await http.Request.ReadFormAsync(http.RequestAborted).ConfigureAwait(false);
        var decision = form["decision"].ToString();
        if (subject is null) {
            return HtmlPage.Message(http, "Couldn't do that", "Sign in again.", StatusCodes.Status401Unauthorized);
        }
        if (decision == "withdraw") {
            var withdrawn = await bus.InvokeAsync<ApprovalResult>(new WithdrawApproval(id, subject), http.RequestAborted).ConfigureAwait(false);
            return withdrawn.Succeeded
                ? HtmlPage.Message(http, "Withdrawn", "Nobody will be asked to approve it, and the call won't run.", StatusCodes.Status200OK)
                : HtmlPage.Message(http, "Couldn't withdraw it", withdrawn.Error ?? "The request has changed.", StatusCodes.Status409Conflict);
        }
        if (decision is not ("confirm" or "cancel")) {
            return HtmlPage.Message(http, "Couldn't do that", "That form wasn't sent as expected. Reload the page and try again.", StatusCodes.Status400BadRequest);
        }
        var confirm = decision == "confirm";
        if (confirm && !SignedInRecently(http)) {
            var again = $"/account/signin?ReturnUrl={Uri.EscapeDataString($"{Path}/{id}")}";
            return HtmlPage.Message(http, "Sign in again to confirm",
                "Confirming a call needs a sign-in from the last 10 minutes, so nobody else, and no automated browser, can confirm it with an old session.",
                StatusCodes.Status403Forbidden, (again, "Sign in again"));
        }
        var result = await bus.InvokeAsync<ApprovalResult>(new ConfirmApproval(id, subject, confirm), http.RequestAborted).ConfigureAwait(false);
        if (!result.Succeeded) {
            return HtmlPage.Message(http, "Couldn't do that", result.Error ?? "The request has changed.", StatusCodes.Status409Conflict);
        }
        var approval = (await bus.InvokeAsync<ApprovalDetail>(new GetApproval(id), http.RequestAborted).ConfigureAwait(false)).Approval;
        return HtmlPage.Message(http, confirm ? "Confirmed" : "Cancelled", confirm
            ? $"Go back to your AI and say \"Run the same {(approval is null ? "" : $"{approval.Server}__{approval.Tool} ")}call again\"{(approval is null ? "" : $" before {Utc(approval.ExpiresAt)}")}. "
                + "It runs once, with exactly those arguments. You can close this page."
            : "The call won't run.", StatusCodes.Status200OK);
    }

    private static IResult Status(HttpContext http, ApprovalInfo approval, bool notified, IAntiforgery antiforgery, Uri review) {
        var e = HtmlPage.Encoder;
        var tool = $"{approval.Server}__{approval.Tool}";
        var decider = approval.DecidedByName ?? approval.DecidedBy ?? "an approver";
        var waiting = approval.State == ApprovalState.Pending && approval.ExpiresAt > DateTimeOffset.UtcNow;
        var (title, line) = approval.State switch {
            ApprovalState.Pending when !waiting => ("Expired", "Nobody decided in time. Run the call again to ask again."),
            ApprovalState.Pending => ("Waiting for an approver",
                $"Someone with approval rights at your company has to approve it. Waiting since {Utc(approval.RequestedAt)}; the request stays open until {Utc(approval.ExpiresAt)}."),
            ApprovalState.Approved => ("Approved",
                $"{decider} approved it at {Utc(approval.DecidedAt)}. Ask your AI to run the same request again before {Utc(approval.ExpiresAt)}; it runs once."),
            ApprovalState.Used => ("Done", "It was approved and has run. Running it again asks again."),
            ApprovalState.Denied when approval.DecidedBy == approval.Subject => ("Cancelled", "You cancelled this call, so it didn't run."),
            ApprovalState.Denied => ("Denied", $"{decider} denied it at {Utc(approval.DecidedAt)}, so it didn't run."),
            ApprovalState.Revoked => ("Approval revoked",
                $"{approval.RevokedByName ?? "An approver"} took the approval back at {Utc(approval.RevokedAt)}, so it can't run."),
            ApprovalState.Withdrawn => ("Withdrawn", "You withdrew this request, so it didn't run."),
            ApprovalState.Expired => ("Expired", "Nobody decided in time. Run the call again to ask again."),
            _ => ("Recorded", "Neti recorded that this call would need approval; it wasn't held."),
        };
        var note = approval.State switch {
            ApprovalState.Approved when approval.Comment is { } said && approval.DecidedBy != approval.Subject => $"<p>Their note: <b>{e.Encode(said)}</b></p>",
            ApprovalState.Denied when approval.Comment is { } comment && approval.DecidedBy != approval.Subject => $"<p>Their reason: <b>{e.Encode(comment)}</b></p>",
            ApprovalState.Revoked when approval.RevokeComment is { } why => $"<p>Their reason: <b>{e.Encode(why)}</b></p>",
            _ => "",
        };
        var action = "";
        if (waiting) {
            var tokens = antiforgery.GetAndStoreTokens(http);
            action = $"""
                <p>{(notified ? "Approvers were notified." : "Nobody was notified automatically. Send an approver this link to review it:")}</p>
                {(notified ? "" : $"<input id=\"review-link\" class=\"copy\" type=\"text\" readonly aria-label=\"Review link for an approver\" value=\"{e.Encode(review.ToString())}\"><div class=\"links\"><button type=\"button\" class=\"link tall\" data-copy=\"review-link\">Copy the link</button></div>")}
                <p class="hint" id="approval-live" role="status" aria-live="polite">This page checks for a decision every 10 seconds.</p>
                <details class="withdraw">
                  <summary>Withdraw the request…</summary>
                  <form method="post">
                    <p>Nobody will be asked to approve it any more, and the call won't run. You can ask your AI to run it again later, which asks again.</p>
                    <input type="hidden" name="{e.Encode(tokens.FormFieldName)}" value="{e.Encode(tokens.RequestToken ?? "")}">
                    <button class="button danger" type="submit" name="decision" value="withdraw">Withdraw it</button>
                  </form>
                </details>
                """;
        }
        return HtmlPage.Render(http, title, $"""
            <div data-state="{approval.State}" data-state-url="{Path}/{approval.Id}/state">
            <p class="state state-{approval.State.ToString().ToLowerInvariant()}">{e.Encode(title)}</p>
            <h1>{e.Encode(title)}: <code>{e.Encode(tool)}</code></h1>
            {(approval.Client is null ? "" : $"<p>Client: <b>{e.Encode(approval.Client)}</b></p>")}
            <p>{e.Encode(line)}</p>
            {note}
            <p><b>{(approval.Risk == RiskLevel.None ? "Low" : approval.Risk.ToString())} risk</b>: {e.Encode(string.Join("; ", approval.Reasons))}.</p>
            {(waiting ? "<p>When it's approved, this page updates. Then ask your AI to run the same call again.</p>" : "")}
            {(approval.RequesterReason is { } given ? $"<p>Your reason: <b>{e.Encode(given)}</b></p>" : "")}
            <details><summary>What you asked to run</summary><pre class="copy" tabindex="0">{TextBreaks.Html(Pretty(approval.ArgumentsJson), e)}</pre></details>
            {action}
            </div>
            """, wide: true, refreshSeconds: waiting ? 20 : null, script: ScriptPath);
    }

    private static string Utc(DateTimeOffset? at) => at is { } value ? $"{value.UtcDateTime:yyyy-MM-dd HH:mm} UTC" : "";

    private static async Task<IResult> StateAsync(Guid id, HttpContext http, IMessageBus bus) {
        var subject = http.User.FindFirst(NetiClaims.Subject)?.Value;
        var approval = (await bus.InvokeAsync<ApprovalDetail>(new GetApproval(id), http.RequestAborted).ConfigureAwait(false)).Approval;
        if (approval is null || approval.Subject != subject) {
            return Results.NotFound();
        }
        var state = approval.State == ApprovalState.Pending && approval.ExpiresAt <= DateTimeOffset.UtcNow ? ApprovalState.Expired : approval.State;
        http.Response.Headers.CacheControl = "no-store";
        return Results.Json(new { state = state.ToString() });
    }

    private static bool SignedInRecently(HttpContext http) =>
        long.TryParse(http.User.FindFirst(NetiClaims.AuthTime)?.Value, System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var at)
        && DateTimeOffset.UtcNow - DateTimeOffset.FromUnixTimeSeconds(at) <= TimeSpan.FromMinutes(10);

    internal static string Pretty(string json) {
        try {
            using var document = JsonDocument.Parse(json);
            return JsonSerializer.Serialize(document.RootElement, PrettyJson);
        } catch (JsonException) {
            return json;
        }
    }

    internal static string Capitalize(string text) => text.Length == 0 ? text : char.ToUpperInvariant(text[0]) + text[1..];

    private static readonly JsonSerializerOptions PrettyJson = new() { WriteIndented = true };

    private const string WarningIcon =
        """<svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3 2 21h20L12 3z"/><path d="M12 10v5"/><path d="M12 18h.01"/></svg>""";
}
