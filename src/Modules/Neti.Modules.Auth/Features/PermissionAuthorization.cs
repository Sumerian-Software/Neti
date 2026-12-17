using Microsoft.AspNetCore.Authorization;
using Neti.Abstractions.Security;
using Neti.Modules.Access.Contracts;

namespace Neti.Modules.Auth;

/// <summary>Requires a permission, or with none any permission at all, resolved live so a revoked role applies at once.</summary>
internal sealed record PermissionRequirement(string? Permission) : IAuthorizationRequirement;

internal sealed class PermissionHandler(IPermissions permissions) : AuthorizationHandler<PermissionRequirement> {
    protected override async Task HandleRequirementAsync(AuthorizationHandlerContext context, PermissionRequirement requirement) {
        if (context.User.FindFirst(NetiClaims.Subject)?.Value is not { } subject) {
            return;
        }
        var held = await permissions.ForAsync(subject, CancellationToken.None).ConfigureAwait(false);
        if (requirement.Permission is null ? held.Any : held.Has(requirement.Permission)) {
            context.Succeed(requirement);
        }
    }
}
