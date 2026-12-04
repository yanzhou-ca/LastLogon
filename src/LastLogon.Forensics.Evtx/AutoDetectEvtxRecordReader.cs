using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Evtx;

/// <summary>
/// Pluggable backend for parsing binary Windows EVTX (<c>ElfFile\0</c>) streams into raw event XML.
/// Allows dropping in <c>EricZimmerman/evtx</c> (NuGet <c>evtx</c>) without coupling the rest of the pipeline.
/// </summary>
public interface IBinaryEvtxBackend
{
    IEnumerable<string> ReadEventXml(Stream binaryEvtxStream, Action<string>? onParseError = null);
}

/// <summary>
/// Inspects the stream magic bytes (<c>ElfFile\0</c> vs XML) and automatically dispatches to either
/// the binary EVTX backend or <see cref="XmlEvtxRecordReader"/>.
/// </summary>
public sealed class AutoDetectEvtxRecordReader : IEvtxRecordReader
{
    private static readonly byte[] EvtxMagic = "ElfFile\0"u8.ToArray();

    private readonly XmlEvtxRecordReader _xmlReader = new();
    private readonly IBinaryEvtxBackend? _binaryBackend;

    public AutoDetectEvtxRecordReader(IBinaryEvtxBackend? binaryBackend = null)
    {
        _binaryBackend = binaryBackend ?? CreateDefaultBinaryBackend();
    }

    public static bool HasBinaryEvtxSignature(ReadOnlySpan<byte> header)
    {
        if (header.Length < EvtxMagic.Length) return false;
        for (var i = 0; i < EvtxMagic.Length; i++)
        {
            if (header[i] != EvtxMagic[i]) return false;
        }
        return true;
    }

    public IEnumerable<RawEventXml> ReadEvents(
        Stream stream,
        string host,
        string channelHint,
        string? artifactSha256,
        Action<string>? onParseError = null)
    {
        ArgumentNullException.ThrowIfNull(stream);

        using var buffered = new MemoryStream();
        stream.CopyTo(buffered);
        var bytes = buffered.ToArray();
        if (bytes.Length == 0)
            yield break;

        if (HasBinaryEvtxSignature(bytes))
        {
            if (_binaryBackend is null)
            {
                onParseError?.Invoke(
                    $"Binary .evtx artifact detected for {host}/{channelHint} ({bytes.Length} bytes), "
                    + "but no binary EVTX backend is enabled. Rebuild with -p:UseEzEvtx=true (NuGet package 'evtx') to parse binary .evtx files offline.");
                yield break;
            }

            using var binStream = new MemoryStream(bytes, writable: false);
            foreach (var xml in _binaryBackend.ReadEventXml(binStream, onParseError))
            {
                yield return new RawEventXml(host, channelHint, xml, artifactSha256);
            }
            yield break;
        }

        using var xmlStream = new MemoryStream(bytes, writable: false);
        foreach (var raw in _xmlReader.ReadEvents(xmlStream, host, channelHint, artifactSha256, onParseError))
        {
            yield return raw;
        }
    }

    private static IBinaryEvtxBackend? CreateDefaultBinaryBackend()
    {
#if USE_EZ_EVTX
        return new EricZimmermanEvtxBackend();
#else
        return null;
#endif
    }

#if USE_EZ_EVTX
    private sealed class EricZimmermanEvtxBackend : IBinaryEvtxBackend
    {
        public IEnumerable<string> ReadEventXml(Stream binaryEvtxStream, Action<string>? onParseError = null)
        {
            var log = new global::evtx.EventLog(binaryEvtxStream);
            foreach (var record in log.GetEventRecords())
            {
                string xml;
                try
                {
                    xml = record.ConvertPayloadToXml();
                }
                catch (Exception ex)
                {
                    onParseError?.Invoke($"Binary EVTX record {record.RecordNumber} failed to render: {ex.Message}");
                    continue;
                }
                yield return xml;
            }
        }
    }
#endif
}
