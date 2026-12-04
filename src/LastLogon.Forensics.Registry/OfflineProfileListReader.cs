using System.Text;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Registry;

/// <summary>Pluggable reader boundary for extracting ProfileList records from an offline SOFTWARE Registry hive.</summary>
public interface IProfileRegistryReader
{
    IReadOnlyList<ProfileRegistryRecord> ReadProfileList(
        Stream hiveStream,
        string host,
        Action<string>? onWarning = null);
}

/// <summary>
/// Pure-function helpers for decoding Windows ProfileList values (including 64-bit FILETIME
/// split across LocalProfileLoadTimeHigh/Low and LocalProfileUnloadTimeHigh/Low) and checking
/// REGF binary hive signatures.
/// </summary>
public static class ProfileListDecoder
{
    public const string ProfileListSubKey = @"Microsoft\Windows NT\CurrentVersion\ProfileList";
    private static readonly byte[] RegfMagic = "regf"u8.ToArray();

    /// <summary>True when the stream begins with the 4-byte Windows Registry hive signature ("regf").</summary>
    public static bool HasRegfSignature(ReadOnlySpan<byte> header)
        => header.Length >= 4
           && header[0] == RegfMagic[0]
           && header[1] == RegfMagic[1]
           && header[2] == RegfMagic[2]
           && header[3] == RegfMagic[3];

    /// <summary>
    /// Combines Windows ProfileList High/Low DWORD values into a UTC <see cref="DateTimeOffset"/>.
    /// Returns null when both parts are missing, zero, or out of valid FILETIME range.
    /// </summary>
    public static DateTimeOffset? DecodeSplitFileTime(uint? high, uint? low)
    {
        if (high is null || low is null) return null;
        var combined = ((long)high.Value << 32) | low.Value;
        if (combined <= 0) return null;

        try
        {
            return DateTimeOffset.FromFileTime(combined).ToUniversalTime();
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

    /// <summary>Builds a normalized <see cref="ProfileRegistryRecord"/> from raw key values.</summary>
    public static ProfileRegistryRecord? BuildRecord(
        string host,
        string subKeyName,
        string? profileImagePath,
        uint? loadHigh,
        uint? loadLow,
        uint? unloadHigh,
        uint? unloadLow,
        bool isDeleted = false)
    {
        if (string.IsNullOrWhiteSpace(subKeyName) || !subKeyName.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
            return null;
        if (string.IsNullOrWhiteSpace(profileImagePath))
            return null;

        return new ProfileRegistryRecord(
            host,
            subKeyName.Trim(),
            profileImagePath.Trim(),
            DecodeSplitFileTime(loadHigh, loadLow),
            DecodeSplitFileTime(unloadHigh, unloadLow),
            isDeleted);
    }
}

/// <summary>
/// Reads ProfileList records from an offline SOFTWARE Registry hive.
/// When compiled with <c>-p:UseEzRegistry=true</c>, uses <c>EricZimmerman/Registry</c> directly
/// (supporting deleted keys and .LOG1/.LOG2 transaction log replay). Otherwise validates the REGF
/// header and supports reading exported UTF-8/UTF-16 <c>.reg</c> ProfileList dumps cleanly offline.
/// </summary>
public sealed class OfflineProfileListReader : IProfileRegistryReader
{
    public IReadOnlyList<ProfileRegistryRecord> ReadProfileList(
        Stream hiveStream,
        string host,
        Action<string>? onWarning = null)
    {
        ArgumentNullException.ThrowIfNull(hiveStream);

        using var buffer = new MemoryStream();
        hiveStream.CopyTo(buffer);
        var bytes = buffer.ToArray();
        if (bytes.Length == 0)
            return Array.Empty<ProfileRegistryRecord>();

        if (ProfileListDecoder.HasRegfSignature(bytes))
        {
#if USE_EZ_REGISTRY
            try
            {
                return ReadViaEricZimmermanRegistry(bytes, host, onWarning);
            }
            catch (Exception ex)
            {
                // A damaged or truncated hive must not stop the analysis of the rest of the case.
                onWarning?.Invoke(
                    $"Binary REGF hive for {host} ({bytes.Length} bytes) could not be parsed and was skipped: {ex.Message}");
                return Array.Empty<ProfileRegistryRecord>();
            }
#else
            onWarning?.Invoke(
                $"Binary REGF hive detected for {host} ({bytes.Length} bytes). "
                + "Rebuild with -p:UseEzRegistry=true (NuGet package 'Registry') to parse binary SOFTWARE hives offline.");
            return Array.Empty<ProfileRegistryRecord>();
#endif
        }

        // Fallback: parse standard Windows Registry Editor (.reg) text export of ProfileList
        return ParseRegExportText(DecodeText(bytes), host);
    }

#if USE_EZ_REGISTRY
    private static IReadOnlyList<ProfileRegistryRecord> ReadViaEricZimmermanRegistry(
        byte[] hiveBytes, string host, Action<string>? onWarning)
    {
        var results = new List<ProfileRegistryRecord>();
        var hive = new global::Registry.RegistryHive(hiveBytes, host) { RecoverDeleted = true };
        hive.ParseHive();

        var root = hive.GetKey(ProfileListDecoder.ProfileListSubKey);
        if (root is null)
        {
            onWarning?.Invoke($"ProfileList key not found in SOFTWARE hive for {host}.");
            return results;
        }

        foreach (var sub in root.SubKeys)
        {
            var path = sub.Values.FirstOrDefault(v => v.ValueName.Equals("ProfileImagePath", StringComparison.OrdinalIgnoreCase))?.ValueData;
            var loadHigh = TryParseDword(sub.Values.FirstOrDefault(v => v.ValueName.Equals("LocalProfileLoadTimeHigh", StringComparison.OrdinalIgnoreCase))?.ValueData);
            var loadLow = TryParseDword(sub.Values.FirstOrDefault(v => v.ValueName.Equals("LocalProfileLoadTimeLow", StringComparison.OrdinalIgnoreCase))?.ValueData);
            var unloadHigh = TryParseDword(sub.Values.FirstOrDefault(v => v.ValueName.Equals("LocalProfileUnloadTimeHigh", StringComparison.OrdinalIgnoreCase))?.ValueData);
            var unloadLow = TryParseDword(sub.Values.FirstOrDefault(v => v.ValueName.Equals("LocalProfileUnloadTimeLow", StringComparison.OrdinalIgnoreCase))?.ValueData);

            var rec = ProfileListDecoder.BuildRecord(host, sub.KeyName, path, loadHigh, loadLow, unloadHigh, unloadLow);
            if (rec is not null) results.Add(rec);
        }

        return results;
    }

    private static uint? TryParseDword(string? raw)
        => uint.TryParse(raw, out var val) ? val : null;
#endif

    /// <summary>Parses a <c>reg export</c> text file of ProfileList for lightweight offline testing and triage.</summary>
    public static IReadOnlyList<ProfileRegistryRecord> ParseRegExportText(string text, string host)
    {
        var results = new List<ProfileRegistryRecord>();
        string? currentSid = null;
        string? path = null;
        uint? loadHigh = null, loadLow = null, unloadHigh = null, unloadLow = null;

        void Flush()
        {
            if (currentSid is null) return;
            var rec = ProfileListDecoder.BuildRecord(host, currentSid, path, loadHigh, loadLow, unloadHigh, unloadLow);
            if (rec is not null) results.Add(rec);
            currentSid = null;
            path = null;
            loadHigh = loadLow = unloadHigh = unloadLow = null;
        }

        foreach (var rawLine in text.Split(new[] { "\r\n", "\n" }, StringSplitOptions.None))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith(';')) continue;

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                Flush();
                var keyPath = line[1..^1];
                var idx = keyPath.IndexOf(@"ProfileList\", StringComparison.OrdinalIgnoreCase);
                if (idx >= 0)
                {
                    var candidate = keyPath[(idx + @"ProfileList\".Length)..];
                    if (!candidate.Contains('\\'))
                        currentSid = candidate;
                }
                continue;
            }

            if (currentSid is null) continue;

            var eq = line.IndexOf('=');
            if (eq <= 0) continue;

            var name = line[..eq].Trim().Trim('"');
            var value = line[(eq + 1)..].Trim();

            if (name.Equals("ProfileImagePath", StringComparison.OrdinalIgnoreCase))
            {
                if (value.StartsWith('"') && value.EndsWith('"') && value.Length >= 2)
                    path = value[1..^1].Replace(@"\\", @"\");
            }
            else if (name.Equals("LocalProfileLoadTimeHigh", StringComparison.OrdinalIgnoreCase))
                loadHigh = ParseRegDword(value);
            else if (name.Equals("LocalProfileLoadTimeLow", StringComparison.OrdinalIgnoreCase))
                loadLow = ParseRegDword(value);
            else if (name.Equals("LocalProfileUnloadTimeHigh", StringComparison.OrdinalIgnoreCase))
                unloadHigh = ParseRegDword(value);
            else if (name.Equals("LocalProfileUnloadTimeLow", StringComparison.OrdinalIgnoreCase))
                unloadLow = ParseRegDword(value);
        }

        Flush();
        return results;
    }

    private static uint? ParseRegDword(string value)
    {
        if (!value.StartsWith("dword:", StringComparison.OrdinalIgnoreCase)) return null;
        return uint.TryParse(
            value["dword:".Length..],
            System.Globalization.NumberStyles.HexNumber,
            System.Globalization.CultureInfo.InvariantCulture,
            out var parsed)
            ? parsed
            : null;
    }

    private static string DecodeText(byte[] bytes)
    {
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        return Encoding.UTF8.GetString(bytes);
    }
}
