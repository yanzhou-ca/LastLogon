using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Integrity;

namespace LastLogon.Forensics.Tests;

internal static class IntegrityModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Integrity: detects Security 1102 clear, EventRecordID gap, and clock rollback", () =>
        {
            var t0 = new DateTimeOffset(2026, 11, 15, 10, 0, 0, TimeSpan.Zero);
            var entries = new[]
            {
                Make("PC-01", "Security", 4624, 100, t0, ForensicEventCategory.LogonSuccess),
                // Gap: 101..104 missing!
                Make("PC-01", "Security", 4624, 105, t0.AddMinutes(5), ForensicEventCategory.LogonSuccess),
                // Clock rollback: 30 minutes backward at record 106
                Make("PC-01", "Security", 4634, 106, t0.AddMinutes(-25), ForensicEventCategory.Logoff),
                // Explicit log clear 1102
                Make("PC-01", "Security", 1102, 107, t0.AddMinutes(10), ForensicEventCategory.LogCleared)
            };

            var findings = IntegrityAnalyzer.Analyze(entries);
            TestAssert.True(findings.Any(f => f.Kind == IntegrityFindingKind.AuditLogCleared && f.Severity == IntegritySeverity.Critical), "Must detect 1102 clear");
            TestAssert.True(findings.Any(f => f.Kind == IntegrityFindingKind.RecordIdGap), "Must detect RecordID gap 100->105");
            TestAssert.True(findings.Any(f => f.Kind == IntegrityFindingKind.ClockRollback), "Must detect clock rollback");
        });

        runner.Test("Integrity: clean monotonic records produce zero findings", () =>
        {
            var t0 = new DateTimeOffset(2026, 11, 15, 10, 0, 0, TimeSpan.Zero);
            var entries = new[]
            {
                Make("PC-01", "Security", 4624, 1, t0, ForensicEventCategory.LogonSuccess),
                Make("PC-01", "Security", 4634, 2, t0.AddMinutes(1), ForensicEventCategory.Logoff),
                Make("PC-01", "Security", 4624, 3, t0.AddMinutes(2), ForensicEventCategory.LogonSuccess)
            };

            var findings = IntegrityAnalyzer.Analyze(entries);
            TestAssert.Equal(0, findings.Count);
        });

        // The time of an event is written by whoever produced the log. A time at the start of the calendar made the
        // comparison with the tolerance overflow, which stopped the analysis of the whole case.
        runner.Test("Integrity: an event at the first instant of the calendar does not stop the analysis", () =>
        {
            var t0 = new DateTimeOffset(2026, 11, 15, 10, 0, 0, TimeSpan.Zero);
            var entries = new[]
            {
                Make("PC-01", "Security", 4624, 1, DateTimeOffset.MinValue, ForensicEventCategory.LogonSuccess),
                Make("PC-01", "Security", 4634, 2, t0, ForensicEventCategory.Logoff),
                Make("PC-01", "Security", 1102, 3, t0.AddMinutes(1), ForensicEventCategory.LogCleared)
            };

            var findings = IntegrityAnalyzer.Analyze(entries);

            TestAssert.True(findings.Any(f => f.Kind == IntegrityFindingKind.AuditLogCleared), "the clear is still found");
            TestAssert.True(!findings.Any(f => f.Kind == IntegrityFindingKind.ClockRollback), "the time moved forward");
        });
    }

    private static ForensicTimelineEntry Make(
        string host, string channel, int eventId, long recordId, DateTimeOffset time, ForensicEventCategory cat)
        => new(time, host, channel, eventId, recordId, cat, "S-1-5-21-1-2-3-500", "admin", "CORP",
            null, "0x1", null, null, null, null, null, new Dictionary<string, string>());
}
