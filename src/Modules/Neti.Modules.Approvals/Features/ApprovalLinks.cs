using Microsoft.Extensions.Configuration;

namespace Neti.Modules.Approvals;

/// <summary>Where people confirm their own calls and where approvers review requests. Public only so Wolverine's generated handlers can take it.</summary>
public sealed class ApprovalLinks(IConfiguration configuration) {
    private readonly string _base = (configuration["Neti:Auth:Issuer"] ?? "").TrimEnd('/');

    /// <summary>The requester's confirm page.</summary>
    public Uri Confirm(Guid id) => new($"{_base}{ConfirmPage.Path}/{id}");

    /// <summary>The approver's review page in the admin interface.</summary>
    public Uri Review(Guid id) => new($"{_base}/admin/approvals/{id}");

    /// <summary>The review page with approve or deny chosen; Neti still signs the approver in, re-checks them and asks them to confirm.</summary>
    public Uri Decide(Guid id, bool approve) => new($"{_base}/admin/approvals/{id}?decide={(approve ? "approve" : "deny")}");

    /// <summary>One detection on the prompt security page.</summary>
    public Uri Detection(Guid id) => new($"{_base}/admin/prompt-security?detection={id}");
}
