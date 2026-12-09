using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Evtx;

/// <summary>
/// Reads text with <see cref="SafeText.Printable(char, bool)"/> applied to every character, so that
/// an XML parser can read all of it. Without this, one character that XML does not allow, such as the
/// escape character in the name of a failed logon, makes a strict parser give up on every event after
/// it, and an intruder could hide the later events by making one record unreadable.
/// </summary>
internal sealed class PrintableTextReader(TextReader inner) : TextReader
{
    public override int Peek()
    {
        var next = inner.Peek();
        return next < 0 ? next : SafeText.Printable((char)next, keepLineBreaks: true);
    }

    public override int Read()
    {
        var next = inner.Read();
        return next < 0 ? next : SafeText.Printable((char)next, keepLineBreaks: true);
    }

    public override int Read(char[] buffer, int index, int count)
    {
        var read = inner.Read(buffer, index, count);
        for (var position = index; position < index + read; position++)
            buffer[position] = SafeText.Printable(buffer[position], keepLineBreaks: true);

        return read;
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing) inner.Dispose();
        base.Dispose(disposing);
    }
}
