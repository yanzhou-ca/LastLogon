namespace LastLogon.Core;

public static class InputParser
{
    public static IReadOnlyList<string> ParseComputers(string text)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (var raw in (text ?? "").Split(new[] { '\r', '\n', ',', ';', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries))
        {
            var name = raw.Trim();
            if (name.Length == 0) continue;
            if (!IsValidComputerName(name))
                throw new FormatException(
                    $"\"{Shorten(name)}\" is not a valid computer name. Use a short name (PC-0142) or a full name "
                    + "(pc-0142.corp.local): letters, digits, hyphens and underscores only. An IP address is not accepted.");
            if (seen.Add(name)) list.Add(name);
        }
        return list;
    }

    /// <summary>
    /// True when the name is a plain host name. One label is a short host name, several labels
    /// are a fully qualified name. Separators, ports and wildcards are not allowed, so the name
    /// can only ever address a host and never a path or a different kind of target. A number is
    /// not a name either: Windows reads <c>10.1.2.3</c>, <c>2130706433</c> and <c>0x7f000001</c>
    /// as addresses, and a name under <c>ipv6-literal.net</c> as an IPv6 address. A connection to an
    /// address cannot use Kerberos, so it would send the operator's credentials as an NTLM exchange
    /// to whatever answers there.
    /// </summary>
    public static bool IsValidComputerName(string name)
    {
        if (name.Length is 0 or > 253) return false;

        var labels = name.Split('.');
        if (labels.Length > 8) return false;

        foreach (var label in labels)
        {
            if (label.Length is 0 or > 63) return false;
            if (!IsAsciiLetterOrDigit(label[0]) || !IsAsciiLetterOrDigit(label[^1])) return false;
            if (!label.All(c => IsAsciiLetterOrDigit(c) || c is '-' or '_')) return false;
        }

        // Windows turns a name under ipv6-literal.net into the IPv6 address that it spells, without asking
        // DNS: 2001-db8--66.ipv6-literal.net is 2001:db8::66. That is an address written as a name.
        if (name.EndsWith(".ipv6-literal.net", StringComparison.OrdinalIgnoreCase)) return false;

        return !IsNumber(labels[^1]);
    }

    /// <summary>A label that is only digits, or <c>0x</c> and hexadecimal digits: how an address ends.</summary>
    private static bool IsNumber(string label)
        => label.All(char.IsAsciiDigit)
           || (label.Length > 2 && label[0] == '0' && (label[1] is 'x' or 'X') && label[2..].All(char.IsAsciiHexDigit));

    /// <summary>
    /// True when the name is a single label, that is, a name that still needs the domain.
    /// </summary>
    public static bool IsShortComputerName(string name)
        => !name.Contains('.');

    /// <summary>
    /// True when the name can be used as a single path segment and handed to another program.
    /// <para>
    /// Windows allows characters such as <c>=</c> in a directory name, so this only rejects what
    /// could break out of a path or a command line: separators, quotes, wildcards and control
    /// characters. Every other character a profile folder can legitimately contain is accepted.
    /// </para>
    /// </summary>
    public static bool IsSafeProfileFolderName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return false;
        if (name is "." or "..") return false;

        foreach (var character in name)
        {
            if (char.IsControl(character)) return false;
            if (character is '"' or '\\' or '/' or '|' or '<' or '>' or ':' or '*' or '?') return false;
        }

        return true;
    }

    private static bool IsAsciiLetterOrDigit(char c)
        => c is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or >= '0' and <= '9';

    /// <summary>The longest stale threshold the window accepts: ten years.</summary>
    public const int MaxStaleDays = 3650;

    /// <summary>
    /// Reads the "stale after" box: a whole number of days from 1 to <see cref="MaxStaleDays"/>.
    /// Anything else is refused instead of being guessed at, so the box never shows a number that
    /// the table is not using.
    /// </summary>
    public static bool TryParseStaleDays(string? text, out int days)
    {
        days = 0;
        var trimmed = text?.Trim();
        if (string.IsNullOrEmpty(trimmed) || trimmed.Length > 4) return false;
        foreach (var character in trimmed)
        {
            if (character is < '0' or > '9') return false;
        }

        var value = int.Parse(trimmed, System.Globalization.CultureInfo.InvariantCulture);
        if (value is < 1 or > MaxStaleDays) return false;

        days = value;
        return true;
    }

    private static string Shorten(string text, int maxLength = 40)
        => text.Length <= maxLength ? text : text[..(maxLength - 1)] + "…";

    public static string NormalizeUsername(string input)
    {
        var u = (input ?? "").Trim();
        var slash = u.LastIndexOf('\\');
        if (slash >= 0) u = u[(slash + 1)..];
        var at = u.IndexOf('@');
        if (at >= 0) u = u[..at];
        return u.Trim();
    }
}
