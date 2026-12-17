using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Rendering;
using Neti.Abstractions.Web;

namespace Neti.Modules.Admin.Components;

/// <summary>Text that wraps after list and path separators, keeping short hyphenated words whole.</summary>
public sealed class Wrapped : ComponentBase {
    [Parameter]
    public string? Text { get; set; }

    protected override void BuildRenderTree(RenderTreeBuilder builder) {
        ArgumentNullException.ThrowIfNull(builder);
        foreach (var piece in TextBreaks.Pieces(Text)) {
            if (piece.KeepTogether) {
                builder.OpenElement(0, "span");
                builder.AddAttribute(1, "class", "neti-keep");
                builder.AddContent(2, piece.Text);
                builder.CloseElement();
            } else {
                builder.AddContent(3, piece.Text);
            }
            if (piece.BreakAfter) {
                builder.OpenElement(4, "wbr");
                builder.CloseElement();
            }
        }
    }
}
