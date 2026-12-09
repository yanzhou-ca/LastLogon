using System.Buffers.Binary;

namespace LastLogon.Forensics.Evtx;

/// <summary>
/// What a binary .evtx file says about itself, held against the file. The library that reads the records leaves out
/// whatever it cannot read without a word: a log that was cut short, a chunk that was wiped, a record that was changed
/// and a header that was changed all read as a smaller log with no problem, and the case then looks complete.
/// <para>
/// The file is a header of 4096 bytes and chunks of 65536 bytes. A chunk has a header (its signature, the identifiers of
/// its first and last record, where its last record is and where its records end, and two checksums) and its records,
/// which follow one another from offset 0x200, each with a signature, a size and an identifier. The checks are made on
/// the file itself and do not use the library, and they were tried on real logs: a clean export, a live log that is
/// still being written (the dirty flag is set, and its newest records are in chunks that the header does not count yet)
/// and copies from a volume shadow, two of which Windows itself calls corrupt. They find nothing in the first two and
/// find the damage in the others, and in the cuts, wipes and edits that the library did not report.
/// </para>
/// <para>
/// What they cannot find is a file that was rewritten with every number put right: a record that was removed and a chunk
/// that was made again with its checksums, or a header that counts one chunk less. Only the identifiers of the records
/// can show that, and they are checked by the analysis of the timeline.
/// </para>
/// </summary>
public static class EvtxFileChecks
{
    private const int HeaderSize = 4096;
    private const int ChunkSize = 65536;
    private const int ChunkHeaderSize = 0x200;
    private const int RecordHeaderSize = 24;
    private const uint RecordSignature = 0x00002A2A;

    private static readonly byte[] ChunkSignature = "ElfChnk\0"u8.ToArray();
    private static readonly uint[] CrcTable = MakeCrcTable();

    /// <summary>
    /// The problems of the file, one sentence each, or none: a header whose checksum is not the one that its content gives,
    /// and the chunks that the header counts and that are cut short, that do not start with their signature, whose header
    /// or whose records do not match their checksums, or whose records, walked one by one, are not the ones that the
    /// header of the chunk says. A file may be longer than its header counts, because a log keeps room for chunks that it
    /// does not use yet. The stream is left where it was.
    /// </summary>
    public static IReadOnlyList<string> Problems(Stream file, int storedChecksum, int calculatedChecksum, int chunkCount)
    {
        ArgumentNullException.ThrowIfNull(file);

        var problems = new List<string>();

        if (storedChecksum != calculatedChecksum)
        {
            problems.Add(
                $"The checksum in the header of the .evtx file ({storedChecksum:X8}) is not the one that its content gives ({calculatedChecksum:X8}), "
                + "so the header was changed or is damaged.");
        }

        if (!file.CanSeek) return problems;

        var position = file.Position;
        var chunk = new byte[ChunkSize];
        var damaged = 0;
        var first = -1;
        var firstReason = string.Empty;

        for (var index = 0; index < chunkCount; index++)
        {
            var reason = ReadChunk(file, index, chunk) ? Fault(chunk) : "the file ends before the end of it";
            if (reason is null) continue;

            damaged++;
            if (first < 0)
            {
                first = index;
                firstReason = reason;
            }
        }

        file.Position = position;

        if (damaged > 0)
        {
            problems.Add(
                $"{damaged} of the {chunkCount} chunks that the header of the .evtx file counts are cut short, wiped or damaged "
                + $"(the first is chunk {first}: {firstReason}), so the records in them were not read completely.");
        }

        return problems;
    }

    /// <summary>
    /// The number of records that the chunks of the file hold, found by walking them. Every chunk that starts with its
    /// signature is walked, those that the header does not count yet too: a log that is being written keeps its newest
    /// records there, and the library reads them. A chunk that is damaged is walked as far as it can be. Null when the
    /// stream cannot be read from any place. The stream is left where it was.
    /// </summary>
    public static long? CountRecords(Stream file)
    {
        ArgumentNullException.ThrowIfNull(file);
        if (!file.CanSeek) return null;

        var position = file.Position;
        var chunk = new byte[ChunkSize];
        long records = 0;

        for (var index = 0; ReadChunk(file, index, chunk); index++)
        {
            if (!chunk.AsSpan(0, ChunkSignature.Length).SequenceEqual(ChunkSignature)) continue;

            var recordsEnd = (int)BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(0x30));
            if (recordsEnd < ChunkHeaderSize || recordsEnd > ChunkSize) continue;

            records += Walk(chunk, recordsEnd, firstIdentifier: 0, checkIdentifiers: false).Records;
        }

        file.Position = position;
        return records;
    }

    /// <summary>
    /// The sentence for a library that read other records than the file holds: fewer, because it skipped what it could not
    /// read, or more, because it read something twice. Null when the numbers are the same.
    /// </summary>
    public static string? RecordCountProblem(long read, long inChunks) =>
        read == inChunks
            ? null
            : $"The library read {read} of the {inChunks} records that the chunks of the .evtx file hold, so records were left out or read twice.";

    /// <summary>The sentence for the records that the library could not parse, or null when it parsed them all.</summary>
    public static string? SkippedRecords(IReadOnlyDictionary<long, string> errorRecords)
    {
        ArgumentNullException.ThrowIfNull(errorRecords);
        if (errorRecords.Count == 0) return null;

        var first = errorRecords.OrderBy(record => record.Key).First();
        return $"{errorRecords.Count} record(s) of the .evtx file could not be parsed and were left out; the first is record {first.Key}: {first.Value}";
    }

    /// <summary>Reads chunk <paramref name="index"/> whole into the buffer. False when the file ends before the chunk does.</summary>
    private static bool ReadChunk(Stream file, int index, byte[] buffer)
    {
        var offset = HeaderSize + (long)index * ChunkSize;
        if (offset + ChunkSize > file.Length) return false;

        file.Position = offset;
        file.ReadExactly(buffer, 0, ChunkSize);
        return true;
    }

    /// <summary>What is wrong with a chunk, or null when nothing is.</summary>
    private static string? Fault(byte[] chunk)
    {
        if (!chunk.AsSpan(0, ChunkSignature.Length).SequenceEqual(ChunkSignature))
            return "it does not start with its signature";

        var headerChecksum = BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(0x7C));
        if (Crc32(chunk.AsSpan(0, 0x78), chunk.AsSpan(0x80, ChunkHeaderSize - 0x80)) != headerChecksum)
            return "its header does not match its checksum";

        var recordsEnd = (int)BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(0x30));
        if (recordsEnd < ChunkHeaderSize || recordsEnd > ChunkSize)
            return "its records do not add up to what its header says";

        var recordsChecksum = BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(0x34));
        if (Crc32(chunk.AsSpan(ChunkHeaderSize, recordsEnd - ChunkHeaderSize)) != recordsChecksum)
            return "its records do not match their checksum";

        var firstIdentifier = BinaryPrimitives.ReadUInt64LittleEndian(chunk.AsSpan(0x18));
        var lastIdentifier = BinaryPrimitives.ReadUInt64LittleEndian(chunk.AsSpan(0x20));
        var lastRecordOffset = (int)BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(0x2C));

        var walk = Walk(chunk, recordsEnd, firstIdentifier, checkIdentifiers: true);
        var addsUp = walk.Intact
            && walk.End == recordsEnd
            && (walk.Records == 0
                ? recordsEnd == ChunkHeaderSize
                : lastIdentifier >= firstIdentifier && (ulong)walk.Records == lastIdentifier - firstIdentifier + 1 && walk.LastRecordOffset == lastRecordOffset);

        return addsUp ? null : "its records do not add up to what its header says";
    }

    private readonly record struct WalkResult(long Records, int End, int LastRecordOffset, bool Intact);

    /// <summary>
    /// Walks the records of a chunk from 0x200 to where they end. With <paramref name="checkIdentifiers"/> they have to
    /// follow one another from <paramref name="firstIdentifier"/>; without, they are only counted, as far as each has its
    /// signature and a size that fits in the chunk.
    /// </summary>
    private static WalkResult Walk(byte[] chunk, int recordsEnd, ulong firstIdentifier, bool checkIdentifiers)
    {
        var offset = ChunkHeaderSize;
        var expected = firstIdentifier;
        long records = 0;
        var lastRecordOffset = 0;

        while (offset < recordsEnd)
        {
            if (offset + RecordHeaderSize > ChunkSize
                || BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(offset)) != RecordSignature)
            {
                return new WalkResult(records, offset, lastRecordOffset, Intact: false);
            }

            var size = (long)BinaryPrimitives.ReadUInt32LittleEndian(chunk.AsSpan(offset + 4));
            var identifier = BinaryPrimitives.ReadUInt64LittleEndian(chunk.AsSpan(offset + 8));
            if (size < RecordHeaderSize || offset + size > ChunkSize || (checkIdentifiers && identifier != expected))
                return new WalkResult(records, offset, lastRecordOffset, Intact: false);

            expected = identifier + 1;
            lastRecordOffset = offset;
            offset += (int)size;
            records++;
        }

        return new WalkResult(records, offset, lastRecordOffset, Intact: true);
    }

    // CRC-32 as the format uses it: the polynomial 0xEDB88320 of IEEE 802.3, bit-reflected.
    private static uint Crc32(ReadOnlySpan<byte> first, ReadOnlySpan<byte> second = default)
    {
        var crc = 0xFFFFFFFFu;
        foreach (var value in first) crc = CrcTable[(crc ^ value) & 0xFF] ^ (crc >> 8);
        foreach (var value in second) crc = CrcTable[(crc ^ value) & 0xFF] ^ (crc >> 8);
        return ~crc;
    }

    private static uint[] MakeCrcTable()
    {
        var table = new uint[256];
        for (uint value = 0; value < 256; value++)
        {
            var crc = value;
            for (var bit = 0; bit < 8; bit++) crc = (crc & 1) != 0 ? 0xEDB88320u ^ (crc >> 1) : crc >> 1;
            table[value] = crc;
        }

        return table;
    }
}
