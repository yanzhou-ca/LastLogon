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

    /// <summary>
    /// What to say when a binary log cannot be read because the build has no reader for it, as the published
    /// executables have none: how to read it anyway. The conversion goes through Get-WinEvent, because wevtutil
    /// writes the text in a code page, with no declaration, and loses the characters that the code page does not have.
    /// </summary>
    public static string NoBinaryBackendMessage(string host, string channelHint, int length) =>
        $"Binary .evtx artifact detected for {host}/{channelHint} ({length} bytes), but this build cannot read binary .evtx files. "
        + "Convert the file to XML that keeps every character, in PowerShell: "
        + "& { '<Events>'; Get-WinEvent -Path <file.evtx> -Oldest | ForEach-Object { $_.ToXml() }; '</Events>' } | Out-File -Encoding utf8 <file.xml>. "
        + "Or build from source with -p:UseEzEvtx=true (read the licence note in the README first).";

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
        {
            onParseError?.Invoke($"Empty artifact for {host}/{channelHint} (0 bytes): there is nothing to read.");
            yield break;
        }

        if (HasBinaryEvtxSignature(bytes))
        {
            if (_binaryBackend is null)
            {
                onParseError?.Invoke(NoBinaryBackendMessage(host, channelHint, bytes.Length));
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

            // The library leaves out what it cannot read without a word, so the file is held against its header.
            foreach (var problem in EvtxFileChecks.Problems(binaryEvtxStream, log.Crc, log.CalculatedCrc, log.ChunkCount))
                onParseError?.Invoke(problem);

            var read = 0L;
            foreach (var record in log.GetEventRecords())
            {
                read++;
                string xml;
                try
                {
                    xml = EvtxLibraryXml.ToEventXml(record.ConvertPayloadToXml());
                }
                catch (Exception ex)
                {
                    onParseError?.Invoke($"Binary EVTX record {record.RecordNumber} failed to render: {ex.Message}");
                    continue;
                }
                yield return xml;
            }

            if (EvtxFileChecks.SkippedRecords(log.ErrorRecords) is { } skipped)
                onParseError?.Invoke(skipped);

            // The library reads what it can and says nothing of the rest, so what it read is held against what the
            // chunks of the file hold.
            if (EvtxFileChecks.CountRecords(binaryEvtxStream) is { } inChunks
                && EvtxFileChecks.RecordCountProblem(read, inChunks) is { } mismatch)
            {
                onParseError?.Invoke(mismatch);
            }
        }
    }
#endif
}
