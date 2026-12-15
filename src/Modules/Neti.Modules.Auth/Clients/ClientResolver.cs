using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

/// <summary>Finds a client by id: configured first, then a metadata document URL, then a dynamic registration.</summary>
internal sealed class ClientResolver(
    ClientRegistry statics,
    IClientStore registrations,
    ClientMetadataResolver metadata,
    IOptions<AuthOptions> options) {
    public async ValueTask<OAuthClient?> FindAsync(string? clientId, CancellationToken cancellationToken) {
        if (string.IsNullOrEmpty(clientId) || clientId.Length > 512) {
            return null;
        }
        if (statics.Find(clientId) is { } configured) {
            return configured;
        }
        if (ClientMetadataResolver.LooksLikeMetadataUrl(clientId)) {
            return options.Value.ClientMetadataDocuments.Enabled
                ? await metadata.ResolveAsync(clientId, cancellationToken).ConfigureAwait(false)
                : null;
        }
        if (options.Value.Registration.Enabled && clientId.StartsWith(RegisteredClient.IdPrefix, StringComparison.Ordinal)) {
            var registered = await registrations.FindAsync(clientId, options.Value.Registration.UnusedClientLifetime, cancellationToken)
                .ConfigureAwait(false);
            return registered?.ToClient();
        }
        return null;
    }
}
