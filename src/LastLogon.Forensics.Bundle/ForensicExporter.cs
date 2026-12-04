using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Bundle;

/// <summary>
/// Exports normalized DFIR timelines, integrity findings, and reconstructed sessions to
/// culture-invariant CSV (with spreadsheet formula-injection protection) and JSONL.
/// </summary>
public static class ForensicExporter
{
    private static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    private static readonly string[] TimelineHeader =
    {
        "TimeUtc", "Host", "Channel", "EventId", "EventRecordId", "Category",
        "AccountSid", "AccountName", "AccountDomain", "SessionId", "LogonId",
        "LogonType", "SourceIp", "WorkstationName", "TargetServerName", "ArtifactSha256"
    };

    public static string ToTimelineCsv(IEnumerable<ForensicTimelineEntry> entries)
    {
        var sb = new StringBuilder();
        sb.Append(string.Join(",", TimelineHeader)).Append("\r\n");

        foreach (var e in entries)
        {
            var cells = new[]
            {
                e.TimeUtc.ToUniversalTime().ToString("O", CultureInfo.InvariantCulture),
                e.Host,
                e.Channel,
                e.EventId.ToString(CultureInfo.InvariantCulture),
                e.EventRecordId?.ToString(CultureInfo.InvariantCulture) ?? "",
                e.Category.ToString(),
                e.AccountSid ?? "",
                e.AccountName ?? "",
                e.AccountDomain ?? "",
                e.SessionId ?? "",
                e.LogonId ?? "",
                e.LogonType?.ToString(CultureInfo.InvariantCulture) ?? "",
                e.SourceIp ?? "",
                e.WorkstationName ?? "",
                e.TargetServerName ?? "",
                e.ArtifactSha256 ?? ""
            };
            sb.Append(string.Join(",", cells.Select(EscapeCsv))).Append("\r\n");
        }

        return sb.ToString();
    }

    public static string ToTimelineJsonl(IEnumerable<ForensicTimelineEntry> entries)
    {
        var sb = new StringBuilder();
        foreach (var entry in entries)
        {
            sb.Append(JsonSerializer.Serialize(entry, CompactJsonOptions)).Append('\n');
        }
        return sb.ToString();
    }

    public static string ToIntegrityJson(IEnumerable<IntegrityFinding> findings)
        => JsonSerializer.Serialize(findings.ToList(), EvidenceBundleWriter.JsonOptions);

    public static string ToSessionsJson(IEnumerable<ReconstructedSession> sessions)
        => JsonSerializer.Serialize(sessions.ToList(), EvidenceBundleWriter.JsonOptions);

    internal static string EscapeCsv(string value)
    {
        if (HasFormulaPrefix(value))
            value = "'" + value;

        return value.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0
            ? "\"" + value.Replace("\"", "\"\"") + "\""
            : value;
    }

    private static bool HasFormulaPrefix(string value)
    {
        foreach (var c in value)
        {
            if (char.IsWhiteSpace(c) || char.IsControl(c)) continue;
            return c is '=' or '+' or '-' or '@';
        }
        return false;
    }
}
