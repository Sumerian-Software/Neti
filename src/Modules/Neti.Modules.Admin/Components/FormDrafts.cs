using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.AspNetCore.Components.Authorization;
using Microsoft.AspNetCore.Components.Server.ProtectedBrowserStorage;

namespace Neti.Modules.Admin.Components;

/// <summary>
/// Keeps a half-finished form in the browser tab, encrypted, while the person signs in again. Leave secrets out of drafts.
/// </summary>
internal sealed class FormDrafts(ProtectedSessionStorage storage, TimeProvider time) {
    private static readonly TimeSpan Lifetime = TimeSpan.FromMinutes(30);

    private sealed record Draft<T>(string Subject, DateTimeOffset KeptAt, T Form);

    public async Task KeepAsync<T>(Task<AuthenticationState>? state, string form, T value) =>
        await storage.SetAsync(Key(form), new Draft<T>((await AdminActor.FromAsync(state).ConfigureAwait(true)).Subject, time.GetUtcNow(), value)).ConfigureAwait(true);

    /// <summary>The draft kept for this person, once; null when there's none, it's old or it can't be read.</summary>
    public async Task<T?> TakeAsync<T>(Task<AuthenticationState>? state, string form) where T : class {
        Draft<T>? draft = null;
        try {
            draft = (await storage.GetAsync<Draft<T>>(Key(form)).ConfigureAwait(true)).Value;
        } catch (Exception ex) when (ex is CryptographicException or JsonException or FormatException) {
        }
        await storage.DeleteAsync(Key(form)).ConfigureAwait(true);
        return draft is not null && draft.Subject == (await AdminActor.FromAsync(state).ConfigureAwait(true)).Subject && time.GetUtcNow() - draft.KeptAt <= Lifetime
            ? draft.Form
            : null;
    }

    private static string Key(string form) => $"neti.draft.{form}";
}
