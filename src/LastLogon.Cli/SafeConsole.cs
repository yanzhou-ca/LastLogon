using System.Text;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Cli;

/// <summary>
/// The console as this tool prints to it. Almost everything it prints comes out of evidence, which is
/// chosen by whoever produced it: the name of a failed logon, the name of a file in a bundle that somebody
/// else made, the text of an error. A terminal carries out the control characters in it, and the escape
/// character is enough to move the cursor up and erase the line that says the integrity is not OK. So
/// every line is shown with <see cref="SafeText"/> applied, whichever statement prints it. The program
/// uses this class where it would use <see cref="System.Console"/>.
/// </summary>
internal static class SafeConsole
{
    public static TextWriter Error { get; } = new SafeErrorWriter();

    public static void WriteLine(string? value = null)
        => System.Console.WriteLine(SafeText.Printable(value, keepLineBreaks: false));

    private sealed class SafeErrorWriter : TextWriter
    {
        public override Encoding Encoding => System.Console.Error.Encoding;

        public override void Write(char value)
            => System.Console.Error.Write(SafeText.Printable(value.ToString(), keepLineBreaks: false));

        public override void Write(string? value)
            => System.Console.Error.Write(SafeText.Printable(value, keepLineBreaks: false));

        public override void WriteLine(string? value)
            => System.Console.Error.WriteLine(SafeText.Printable(value, keepLineBreaks: false));
    }
}
