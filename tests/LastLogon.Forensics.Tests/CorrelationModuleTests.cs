using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Correlation;

namespace LastLogon.Forensics.Tests;

internal static class CorrelationModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Correlation: reconstructs RDP session lifeline and closes on Event 23", () =>
        {
            var t0 = new DateTimeOffset(2026, 11, 15, 9, 0, 0, TimeSpan.Zero);
            var entries = new[]
            {
                Make("PC-01", 1149, ForensicEventCategory.RdpNetworkArrival, t0, null, "jdoe", null, null, "10.0.0.9"),
                Make("PC-01", 4624, ForensicEventCategory.LogonSuccess, t0.AddSeconds(2), "S-1-5-21-1-2-3-1001", "jdoe", null, "0xabc", "10.0.0.9", logonType: 10),
                Make("PC-01", 21, ForensicEventCategory.RdpSessionLogon, t0.AddSeconds(3), null, "jdoe", "3", null, "10.0.0.9"),
                Make("PC-01", 22, ForensicEventCategory.RdpShellStart, t0.AddSeconds(5), null, "jdoe", "3", null, "10.0.0.9"),
                Make("PC-01", 23, ForensicEventCategory.RdpSessionLogoff, t0.AddMinutes(30), null, "jdoe", "3", null, "10.0.0.9")
            };

            var sessions = SessionReconstructor.Reconstruct(entries);
            TestAssert.Equal(1, sessions.Count);
            TestAssert.True(sessions[0].IsRdp, "Session must be flagged as RDP");
            TestAssert.Equal("10.0.0.9", sessions[0].SourceIp);
            TestAssert.Equal(t0.AddMinutes(30), sessions[0].EndUtc);
            TestAssert.Equal(4, sessions[0].Events.Count); // 4624, 21, 22, 23 (1149 does not start a session)
        });

        runner.Test("Correlation: unexpected shutdown 6008 closes open sessions and enriches SID from ProfileList", () =>
        {
            var t0 = new DateTimeOffset(2026, 11, 15, 11, 0, 0, TimeSpan.Zero);
            var entries = new[]
            {
                Make("PC-02", 7001, ForensicEventCategory.LogonSuccess, t0, "S-1-5-21-1-2-3-2002", null, "2", null, null),
                Make("PC-02", 6008, ForensicEventCategory.UnexpectedShutdown, t0.AddHours(2), null, null, null, null, null)
            };
            var profiles = new[]
            {
                new ProfileRegistryRecord("PC-02", "S-1-5-21-1-2-3-2002", @"C:\Users\alice", t0, null)
            };

            var sessions = SessionReconstructor.Reconstruct(entries, profiles);
            TestAssert.Equal(1, sessions.Count);
            TestAssert.Equal("alice", sessions[0].AccountName);
            TestAssert.Equal(t0.AddHours(2), sessions[0].EndUtc);
            TestAssert.True(sessions[0].EndReason?.Contains("6008") == true, "EndReason should cite Event 6008");
        });

        runner.Test("Correlation: builds cross-host lateral movement graph and clusters 4625 bursts", () =>
        {
            var t0 = new DateTimeOffset(2026, 11, 15, 12, 0, 0, TimeSpan.Zero);
            var entries = new List<ForensicTimelineEntry>
            {
                Make("PC-01", 4624, ForensicEventCategory.LogonSuccess, t0, "S-1-5-21-1-2-3-1001", "jdoe", null, "0x1", "10.0.0.50", logonType: 10),
                Make("PC-02", 4624, ForensicEventCategory.LogonSuccess, t0.AddMinutes(4), "S-1-5-21-1-2-3-1001", "jdoe", null, "0x2", "10.0.0.50", logonType: 10),
                Make("PC-03", 4648, ForensicEventCategory.ExplicitCredentials, t0.AddMinutes(8), "S-1-5-21-1-2-3-1001", "jdoe", null, "0x3", "10.0.0.50")
            };
            for (var i = 0; i < 6; i++)
            {
                entries.Add(Make("PC-03", 4625, ForensicEventCategory.LogonFailed, t0.AddMinutes(10).AddSeconds(i * 15), null, $"user{i}", null, null, "10.0.0.99"));
            }

            var edges = LateralMovementAnalyzer.BuildMovementGraph(entries, filterAccountOrSid: "jdoe");
            TestAssert.Equal(3, edges.Count);
            TestAssert.Equal("PC-01", edges[0].DestinationHost);
            TestAssert.Equal("PC-03", edges[2].DestinationHost);

            var bursts = LateralMovementAnalyzer.DetectFailedLogonBursts(entries, minFailures: 5);
            TestAssert.Equal(1, bursts.Count);
            TestAssert.Equal(6, bursts[0].FailureCount);
            TestAssert.Equal("10.0.0.99", bursts[0].SourceIp);
        });
    }

    private static ForensicTimelineEntry Make(
        string host, int eventId, ForensicEventCategory cat, DateTimeOffset time,
        string? sid, string? name, string? sessionId, string? logonId, string? ip, int? logonType = null)
        => new(time, host, "Security", eventId, null, cat, sid, name, "CORP",
            sessionId, logonId, logonType, ip, null, null, null, new Dictionary<string, string>());
}
