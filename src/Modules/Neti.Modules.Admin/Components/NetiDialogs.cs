using MudBlazor;

namespace Neti.Modules.Admin.Components;

/// <summary>One look and one way out for every dialog: Esc and a close button, focus left to the dialog's content.</summary>
internal static class NetiDialogs {
    public static DialogOptions Options(MaxWidth width = MaxWidth.Small) => new() {
        MaxWidth = width, FullWidth = true, CloseOnEscapeKey = true, CloseButton = true, DefaultFocus = DefaultFocus.Element,
    };

    /// <summary>Asks before something that is hard to undo; the confirm button is red when it destroys or removes.</summary>
    public static async Task<bool> ConfirmAsync(this IDialogService dialogs, string title, string message, string confirmText,
        IReadOnlyList<string>? consequences = null, bool destructive = true) {
        var dialog = await dialogs.ShowAsync<ConfirmDialog>(title, new DialogParameters<ConfirmDialog> {
            { d => d.Title, title }, { d => d.Message, message }, { d => d.ConfirmText, confirmText },
            { d => d.Consequences, consequences }, { d => d.Destructive, destructive },
        }, Options() with { DefaultFocus = DefaultFocus.None }).ConfigureAwait(true);
        return await dialog.Result.ConfigureAwait(true) is { Canceled: false };
    }
}
