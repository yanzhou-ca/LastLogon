using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Integrity;

/// <summary>Configuration thresholds for forensic integrity &amp; anti-forensics anomaly detection.</summary>
public sealed record IntegrityOptions(
    TimeSpan ClockRollbackTolerance,
    TimeSpan? SilentTimeGapThreshold = null)
{
    public static readonly IntegrityOptions Default = new(
        ClockRollbackTolerance: TimeSpan.FromMinutes(5),
        SilentTimeGapThreshold: null);
}

/// <summary>
/// Pure-function anti-forensics detector. Inspects normalized timeline entries per (Host, Channel)
/// for explicit log clears (Security 1102, System 104), EventRecordID gaps (inspired by Chainsaw
/// to catch selective deletion), clock rollbacks, and optional silent time gaps.
/// </summary>
public static class IntegrityAnalyzer
{
    public static IReadOnlyList<IntegrityFinding> Analyze(
        IEnumerable<ForensicTimelineEntry> entries,
        IntegrityOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var opts = options ?? IntegrityOptions.Default;
        var findings = new List<IntegrityFinding>();

        var groups = entries.GroupBy(
            e => (Host: e.Host, Channel: e.Channel),
            new HostChannelComparer());

        foreach (var group in groups)
        {
            var list = group.ToList();

            // 1. Explicit log clears (Security 1102, System 104)
            foreach (var entry in list.Where(e => e.Category == ForensicEventCategory.LogCleared))
            {
                var isAudit = entry.EventId == 1102;
                var actor = FormatActor(entry);
                var logonId = entry.LogonId is not null ? $" (LogonId {entry.LogonId})" : "";
                findings.Add(new IntegrityFinding(
                    IntegritySeverity.Critical,
                    isAudit ? IntegrityFindingKind.AuditLogCleared : IntegrityFindingKind.SystemLogCleared,
                    group.Key.Host,
                    group.Key.Channel,
                    entry.TimeUtc,
                    $"{(isAudit ? "Security audit log" : "Event log")} was cleared (Event {entry.EventId}) by {actor}{logonId}.",
                    entry.EventRecordId is { } rid ? new[] { rid } : Array.Empty<long>()));
            }

            // 2. RecordID gap & clock rollback checks (only on records that carry EventRecordID)
            var orderedById = list
                .Where(e => e.EventRecordId.HasValue)
                .OrderBy(e => e.EventRecordId!.Value)
                .ToList();

            for (var i = 1; i < orderedById.Count; i++)
            {
                var prev = orderedById[i - 1];
                var curr = orderedById[i];
                var prevId = prev.EventRecordId!.Value;
                var currId = curr.EventRecordId!.Value;

                if (currId > prevId + 1)
                {
                    var missingCount = currId - prevId - 1;
                    findings.Add(new IntegrityFinding(
                        IntegritySeverity.Warning,
                        IntegrityFindingKind.RecordIdGap,
                        group.Key.Host,
                        group.Key.Channel,
                        curr.TimeUtc,
                        $"Detected EventRecordID gap of {missingCount} record(s) between {prevId} and {currId} (possible selective record deletion or filtered export).",
                        new[] { prevId, currId }));
                }

                // Compared as a difference, which cannot overflow: the time of an event is whatever its producer wrote.
                var delta = prev.TimeUtc - curr.TimeUtc;
                if (delta > opts.ClockRollbackTolerance)
                {
                    findings.Add(new IntegrityFinding(
                        IntegritySeverity.Warning,
                        IntegrityFindingKind.ClockRollback,
                        group.Key.Host,
                        group.Key.Channel,
                        curr.TimeUtc,
                        $"Clock stepped backward by {delta.TotalMinutes:F1} minutes between EventRecordID {prevId} ({prev.TimeUtc:O}) and {currId} ({curr.TimeUtc:O}).",
                        new[] { prevId, currId }));
                }

                if (opts.SilentTimeGapThreshold is { } gapThreshold
                    && curr.TimeUtc - prev.TimeUtc > gapThreshold)
                {
                    var gap = curr.TimeUtc - prev.TimeUtc;
                    findings.Add(new IntegrityFinding(
                        IntegritySeverity.Info,
                        IntegrityFindingKind.SilentTimeGap,
                        group.Key.Host,
                        group.Key.Channel,
                        curr.TimeUtc,
                        $"Silent window of {gap.TotalMinutes:F0} minutes between EventRecordID {prevId} and {currId}.",
                        new[] { prevId, currId }));
                }
            }
        }

        return findings
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.TimeUtc ?? DateTimeOffset.MinValue)
            .ToList();
    }

    private static string FormatActor(ForensicTimelineEntry entry)
    {
        if (!string.IsNullOrWhiteSpace(entry.AccountDomain) && !string.IsNullOrWhiteSpace(entry.AccountName))
            return $"{entry.AccountDomain}\\{entry.AccountName}";
        return entry.AccountName ?? entry.AccountSid ?? "unknown account";
    }

    private sealed class HostChannelComparer : IEqualityComparer<(string Host, string Channel)>
    {
        public bool Equals((string Host, string Channel) x, (string Host, string Channel) y)
            => string.Equals(x.Host, y.Host, StringComparison.OrdinalIgnoreCase)
               && string.Equals(x.Channel, y.Channel, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Host, string Channel) obj)
            => HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Host),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Channel));
    }
}
