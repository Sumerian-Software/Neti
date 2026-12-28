using Microsoft.Extensions.Options;

namespace Neti.Modules.Auth;

/// <summary>A client, or null and why its metadata document was refused, when it has one.</summary>
internal readonly record struct ClientLookup(OAuthClient? Client, string? Refusal);

/// <summary>Finds a client by id: configured first, then a metadata document URL, then a dynamic registration.</summary>
internal sealed class ClientResolver(
    ClientRegistry statics,
    IClientStore registrations,
    ClientMetadataResolver metadata,
    IOptions<AuthOptions> options) {
    public async ValueTask<OAuthClient?> FindAsync(string? clientId, CancellationToken cancellationToken) =>
        (await LookUpAsync(clientId, cancellationToken).ConfigureAwait(false)).Client;

    public async ValueTask<ClientLookup> LookUpAsync(string? clientId, CancellationToken cancellationToken) {
        if (string.IsNullOrEmpty(clientId) || clientId.Length > 512) {
            return default;
        }
        if (statics.Find(clientId) is { } configured) {
            return new(configured, null);
        }
        if (ClientMetadataResolver.LooksLikeMetadataUrl(clientId)) {
            return options.Value.ClientMetadataDocuments.Enabled
                ? await metadata.ResolveAsync(clientId, cancellationToken).ConfigureAwait(false)
                : new(null, "client metadata documents are switched off");
        }
        if (options.Value.Registration.Enabled && clientId.StartsWith(RegisteredClient.IdPrefix, StringComparison.Ordinal)) {
            var registered = await registrations.FindAsync(clientId, options.Value.Registration.UnusedClientLifetime, cancellationToken)
                .ConfigureAwait(false);
            return new(registered?.ToClient(), null);
        }
        return default;
    }
}
