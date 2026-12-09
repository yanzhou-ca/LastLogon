namespace LastLogon.Forensics.Abstractions;

/// <summary>
/// The text of evidence is chosen by whoever produced the evidence: the name of a failed logon is
/// typed by whoever tries, and a hostile computer writes whatever it likes into its logs and into
/// the files that it serves. Four things must not be able to come out of it unchanged: a character
/// that XML does not allow, which makes a strict parser refuse the event or the rest of the file;
/// a control character, which a terminal executes (the escape character starts a command that can
/// erase the line that says the integrity is not OK); a character that reorders or splits
/// text, which a report then shows differently from what it holds; and a character that shows as
/// nothing, which lets one name pass for another. Each is shown as a visible character in its
/// place, so that it stays in the record where it can be seen.
/// </summary>
public static class SafeText
{
    /// <summary>
    /// The character to show for <paramref name="c"/>. The control characters of ASCII become their
    /// control pictures (U+241B shows the escape character), and the other characters that must not
    /// stand in text become the replacement character. A tab and the line breaks are kept when
    /// <paramref name="keepLineBreaks"/> is true, which a value in the evidence may hold; where a line is
    /// printed, they would forge a line.
    /// </summary>
    public static char Printable(char c, bool keepLineBreaks)
    {
        if (c is '\t' or '\n' or '\r') return keepLineBreaks ? c : (char)(0x2400 + c);

        return c switch
        {
            < ' ' => (char)(0x2400 + c),
            '\u007F' => '\u2421',
            >= '\u0080' and <= '\u009F' => '\uFFFD',
            '\u2028' or '\u2029' or '\uFFFE' or '\uFFFF' => '\uFFFD',
            >= '\u202A' and <= '\u202E' or >= '\u2066' and <= '\u2069' => '\uFFFD',
            _ => c,
        };
    }

    /// <summary>
    /// <paramref name="text"/> with <see cref="Printable(char, bool)"/> applied, a surrogate that has no
    /// partner, which is not text, replaced too, and so is a character that shows as nothing. A pair of
    /// surrogates is one character and stays, unless it is a tag character that carries text nobody sees.
    /// </summary>
    public static string Printable(string? text, bool keepLineBreaks)
    {
        if (string.IsNullOrEmpty(text)) return text ?? string.Empty;

        for (var index = 0; index < text.Length; index++)
        {
            if (Replacement(text, index, keepLineBreaks) is null) continue;

            // Each character of UTF-16 has its own replacement, so the text keeps its length.
            var chars = text.ToCharArray();
            for (; index < chars.Length; index++)
                chars[index] = Replacement(text, index, keepLineBreaks) ?? chars[index];

            return new string(chars);
        }

        return text;
    }

    /// <summary>The character that replaces the one at <paramref name="index"/>, or null when it stays.</summary>
    private static char? Replacement(string text, int index, bool keepLineBreaks)
    {
        var c = text[index];
        if (char.IsHighSurrogate(c))
        {
            return index + 1 < text.Length && char.IsLowSurrogate(text[index + 1])
                ? (IsHiddenTag(text, index) ? '\uFFFD' : null)
                : '\uFFFD';
        }

        if (char.IsLowSurrogate(c))
        {
            return index > 0 && char.IsHighSurrogate(text[index - 1])
                ? (IsHiddenTag(text, index - 1) ? '\uFFFD' : null)
                : '\uFFFD';
        }

        var printable = Printable(c, keepLineBreaks);
        if (printable != c) return printable;

        return HasNoShape(c) ? '\uFFFD' : null;
    }

    /// <summary>
    /// A character that shows as nothing and that no script needs. It lets a name pass for another one: "jdoe" with
    /// a zero width space in it is a different account that reads the same. The joiners of Persian and of emoji, the
    /// marks of right-to-left text and the variation selectors show nothing either, and are not here, because the text
    /// that uses them is not the same without them. Only the string overload applies this:
    /// <see cref="Printable(char, bool)"/> serves the reader of the text of an export, where a character that shows as
    /// nothing breaks no parser.
    /// </summary>
    private static bool HasNoShape(char c) =>
        c is '\u00AD' or '\u034F' or '\u115F' or '\u1160' or '\u180E' or '\u200B' or '\u2800' or '\u3164' or '\uFEFF' or '\uFFA0'
        || c is >= '\u2060' and <= '\u206F'
        || c is >= '\uFFF9' and <= '\uFFFB';

    // The block of the Unicode tag characters: invisible, and each one stands for an ASCII character, so a name can carry
    // a sentence that nobody sees.
    private static bool IsTag(string text, int highIndex) =>
        highIndex + 1 < text.Length
        && char.IsHighSurrogate(text[highIndex])
        && char.IsLowSurrogate(text[highIndex + 1])
        && char.ConvertToUtf32(text[highIndex], text[highIndex + 1]) is >= 0xE0000 and <= 0xE007F;

    /// <summary>
    /// A tag character that stands where nobody expects text. The only use that a person has for them is to end the
    /// flag of a region, as in England: the waving black flag, and the tags that follow it without anything between.
    /// </summary>
    private static bool IsHiddenTag(string text, int highIndex)
    {
        if (!IsTag(text, highIndex)) return false;

        var start = highIndex;
        while (start >= 2 && IsTag(text, start - 2)) start -= 2;

        var followsFlag = start >= 2
            && text[start - 2] == '\uD83C'
            && text[start - 1] == '\uDFF4'; // U+1F3F4, the waving black flag
        return !followsFlag;
    }
}
