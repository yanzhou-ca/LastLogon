namespace LastLogon.Forensics.Evtx;

/// <summary>
/// What the header of a binary .evtx file says, held against the file. The library that reads the records
/// leaves out whatever it cannot read without a word: a log that was cut short, a chunk that was wiped and
/// a header that was changed all read as a smaller log with no problem, and the case then looks complete.
/// </summary>
public static class EvtxFileChecks
{
    private const int HeaderSize = 4096;
    private const int ChunkSize = 65536;

    private static readonly byte[] ChunkSignature = "ElfChnk\0"u8.ToArray();

    /// <summary>
    /// The problems of the file, one sentence each, or none. A file may be longer than its header counts,
    /// because a log keeps room for chunks that it does not use yet. The stream is left where it was.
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
        var signature = new byte[ChunkSignature.Length];
        var missing = 0;
        var first = -1;

        for (var chunk = 0; chunk < chunkCount; chunk++)
        {
            if (HasSignature(file, HeaderSize + (long)chunk * ChunkSize, signature)) continue;

            missing++;
            if (first < 0) first = chunk;
        }

        file.Position = position;

        if (missing > 0)
        {
            problems.Add(
                $"{missing} of the {chunkCount} chunks that the header of the .evtx file counts are missing, wiped or damaged (the first is chunk {first}), "
                + "so the records in them were not read.");
        }

        return problems;
    }

    /// <summary>The sentence for the records that the library could not parse, or null when it parsed them all.</summary>
    public static string? SkippedRecords(IReadOnlyDictionary<long, string> errorRecords)
    {
        ArgumentNullException.ThrowIfNull(errorRecords);
        if (errorRecords.Count == 0) return null;

        var first = errorRecords.OrderBy(record => record.Key).First();
        return $"{errorRecords.Count} record(s) of the .evtx file could not be parsed and were left out; the first is record {first.Key}: {first.Value}";
    }

    private static bool HasSignature(Stream file, long offset, byte[] buffer)
    {
        if (offset + buffer.Length > file.Length) return false;

        file.Position = offset;
        file.ReadExactly(buffer);
        return buffer.AsSpan().SequenceEqual(ChunkSignature);
    }
}
