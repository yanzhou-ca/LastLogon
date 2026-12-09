using System.Text;
using System.Xml;
using System.Xml.Linq;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Evtx;

/// <summary>
/// Reads Windows Event XML streams (single &lt;Event&gt;, &lt;Events&gt; wrapper, or concatenated
/// XML fragments as exported by wevtutil / PowerShell Get-WinEvent). Implements
/// <see cref="IEvtxRecordReader"/> so binary EVTX readers (e.g. EricZimmerman/evtx) can be
/// plugged in without changing downstream normalization, integrity, or correlation modules.
/// </summary>
public sealed class XmlEvtxRecordReader : IEvtxRecordReader
{
    static XmlEvtxRecordReader()
    {
        // The Windows code pages (windows-1252 and the OEM ones) are not part of .NET until a program
        // asks for them, and an export that names one would otherwise be read as something else.
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public IEnumerable<RawEventXml> ReadEvents(
        Stream stream,
        string host,
        string channelHint,
        string? artifactSha256,
        Action<string>? onParseError = null)
    {
        ArgumentNullException.ThrowIfNull(stream);

        // Windows writes the text that an attacker typed, such as the name of a failed logon, into
        // the event as it is, and XML does not allow every character. The text is read through
        // PrintableTextReader, which keeps such a character visible so that one record cannot hide the
        // rest, and character checking is off for a character reference to one, which the normalizer
        // replaces after it has been read.
        var settings = new XmlReaderSettings
        {
            ConformanceLevel = ConformanceLevel.Fragment,
            DtdProcessing = DtdProcessing.Prohibit,
            CheckCharacters = false,
            IgnoreWhitespace = true,
            IgnoreComments = true
        };

        // An XML reader that is given a stream decodes the text itself, and then the text cannot be
        // changed before it is read. So the text is decoded here, in the encoding that an XML reader
        // finds for it: from a byte order mark, from the pattern of UTF-16 or from the declaration.
        using var buffered = stream.CanSeek ? null : CopyToMemory(stream);
        var source = buffered ?? stream;
        using var text = new PrintableTextReader(
            new StreamReader(source, DetectEncoding(source, onParseError), detectEncodingFromByteOrderMarks: true, leaveOpen: true));
        using var reader = CreateReader(text, settings, onParseError);
        if (reader is null || !TryReadNext(reader, onParseError))
            yield break;

        while (!reader.EOF)
        {
            if (reader.NodeType == XmlNodeType.Element
                && string.Equals(reader.LocalName, "Event", StringComparison.Ordinal))
            {
                string xml;
                try
                {
                    // ReadOuterXml() advances the reader to the next sibling node automatically.
                    xml = reader.ReadOuterXml();
                }
                catch (XmlException ex)
                {
                    onParseError?.Invoke($"Malformed <Event> XML fragment: {ex.Message}");
                    yield break;
                }
                catch (DecoderFallbackException ex)
                {
                    // Not an ArgumentException to skip: the bytes that follow cannot be told from this one.
                    onParseError?.Invoke(NotValidInItsEncoding(ex));
                    yield break;
                }
                catch (ArgumentException ex)
                {
                    // The writer that serializes the event refuses text that cannot be written, such as a
                    // surrogate on its own, which a character reference can name. That event is lost, with
                    // a warning, and the events after it are still read.
                    onParseError?.Invoke($"Skipped an <Event> whose text cannot be read: {ex.Message}");
                    if (!TryReadNext(reader, onParseError))
                        yield break;
                    continue;
                }

                yield return new RawEventXml(host, channelHint, xml, artifactSha256);
                continue;
            }

            if (!TryReadNext(reader, onParseError))
                yield break;
        }
    }

    private static MemoryStream CopyToMemory(Stream stream)
    {
        var copy = new MemoryStream();
        stream.CopyTo(copy);
        copy.Position = 0;
        return copy;
    }

    /// <summary>
    /// The encoding of the export, as the XML reader finds it in the first bytes. Only the encoding
    /// is wanted from the probe, and it is known before the first node ends, so a start tag that the
    /// probe cannot finish does not matter.
    /// </summary>
    private static Encoding DetectEncoding(Stream stream, Action<string>? onParseError)
    {
        var start = stream.Position;
        var head = new byte[1024];
        var read = stream.Read(head, 0, head.Length);
        stream.Position = start;

        using var probe = new XmlTextReader(new MemoryStream(head, 0, read, writable: false))
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null,
        };

        try
        {
            probe.Read();
        }
        catch (XmlException ex)
        {
            // A start that is not well formed is reported by the real read. What matters here is that no encoding
            // was found, for example because the declaration names one that this process does not have.
            if (probe.Encoding is null)
                onParseError?.Invoke($"No encoding could be found for the export, so it is read as UTF-8: {ex.Message}");
        }

        return Refusing(probe.Encoding) ?? new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
    }

    /// <summary>
    /// A copy of the encoding that refuses a byte that is not valid in it. An encoding replaces such a byte by
    /// default, with "?" or with a character of its own, and a replaced character in the name of an account is a
    /// silent change to the evidence. UTF-16 and UTF-32 are left as they are: they have no bytes that are not
    /// text, and a surrogate on its own is text that the normalizer shows, as it does everywhere else.
    /// </summary>
    private static Encoding? Refusing(Encoding? encoding)
    {
        if (encoding is null || encoding.CodePage is Utf16LittleEndian or Utf16BigEndian or Utf32LittleEndian or Utf32BigEndian)
            return encoding;

        var copy = (Encoding)encoding.Clone();
        copy.DecoderFallback = DecoderFallback.ExceptionFallback;
        return copy;
    }

    private const int Utf16LittleEndian = 1200;
    private const int Utf16BigEndian = 1201;
    private const int Utf32LittleEndian = 12000;
    private const int Utf32BigEndian = 12001;

    private static string NotValidInItsEncoding(DecoderFallbackException ex) =>
        $"The text of the export is not valid in its encoding, so the rest of it was not read: {ex.Message} "
        + "A file that wevtutil wrote through > is in the code page of the console, with no declaration to say so, and has lost the characters that the code page does not have. "
        + "Export it again with Get-WinEvent and Out-File -Encoding utf8 (see the README).";

    // The XML reader decodes the first part of the text when it is created, so the first bytes can fail here.
    private static XmlReader? CreateReader(TextReader text, XmlReaderSettings settings, Action<string>? onParseError)
    {
        try
        {
            return XmlReader.Create(text, settings);
        }
        catch (DecoderFallbackException ex)
        {
            onParseError?.Invoke(NotValidInItsEncoding(ex));
            return null;
        }
    }

    private static bool TryReadNext(XmlReader reader, Action<string>? onParseError)
    {
        try
        {
            return reader.Read();
        }
        catch (XmlException ex)
        {
            onParseError?.Invoke($"XML stream error: {ex.Message}");
            return false;
        }
        catch (DecoderFallbackException ex)
        {
            onParseError?.Invoke(NotValidInItsEncoding(ex));
            return false;
        }
    }
}
