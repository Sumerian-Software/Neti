namespace Neti.Abstractions.Web;

/// <summary>One stretch of text, whether it must stay on one line, and whether a line may break after it.</summary>
public readonly record struct TextPiece(string Text, bool KeepTogether, bool BreakAfter);

/// <summary>
/// Splits text so long values wrap after list and path separators rather than mid-word, and short hyphenated words such
/// as PowerShell cmdlets stay whole. The pieces join back to the original text.
/// </summary>
public static class TextBreaks {
    private const int KeepLimit = 40;
    private static readonly char[] BreakAfter = [',', ';', '|', '/', '&', '?', '='];

    public static IEnumerable<TextPiece> Pieces(string? text) {
        if (string.IsNullOrEmpty(text)) {
            yield break;
        }
        var start = 0;
        for (var i = 0; i < text.Length; i++) {
            var c = text[i];
            if (char.IsWhiteSpace(c)) {
                if (i > start) {
                    yield return Piece(text[start..i], false);
                }
                var end = i;
                while (end < text.Length && char.IsWhiteSpace(text[end])) {
                    end++;
                }
                yield return new TextPiece(text[i..end], false, false);
                start = end;
                i = end - 1;
            } else if (Array.IndexOf(BreakAfter, c) >= 0) {
                yield return Piece(text[start..(i + 1)], true);
                start = i + 1;
            }
        }
        if (start < text.Length) {
            yield return Piece(text[start..], false);
        }
    }

    private static TextPiece Piece(string text, bool breakAfter) =>
        new(text, text.Length <= KeepLimit && text.Contains('-', StringComparison.Ordinal), breakAfter);

    /// <summary>The text as HTML, encoded, with the same break rules.</summary>
    public static string Html(string? text, System.Text.Encodings.Web.HtmlEncoder encoder) {
        ArgumentNullException.ThrowIfNull(encoder);
        var html = new System.Text.StringBuilder();
        foreach (var piece in Pieces(text)) {
            var encoded = encoder.Encode(piece.Text);
            html.Append(piece.KeepTogether ? $"<span class=\"keep\">{encoded}</span>" : encoded);
            if (piece.BreakAfter) {
                html.Append("<wbr>");
            }
        }
        return html.ToString();
    }
}
