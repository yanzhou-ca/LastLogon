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
    public IEnumerable<RawEventXml> ReadEvents(
        Stream stream,
        string host,
        string channelHint,
        string? artifactSha256,
        Action<string>? onParseError = null)
    {
        ArgumentNullException.ThrowIfNull(stream);

        var settings = new XmlReaderSettings
        {
            ConformanceLevel = ConformanceLevel.Fragment,
            DtdProcessing = DtdProcessing.Prohibit,
            IgnoreWhitespace = true,
            IgnoreComments = true
        };

        using var reader = XmlReader.Create(stream, settings);
        if (!TryReadNext(reader, onParseError))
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

                yield return new RawEventXml(host, channelHint, xml, artifactSha256);
                continue;
            }

            if (!TryReadNext(reader, onParseError))
                yield break;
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
    }
}
