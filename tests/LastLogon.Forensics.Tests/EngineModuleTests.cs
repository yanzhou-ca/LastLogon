using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Bundle;
using LastLogon.Forensics.Engine;
using LastLogon.Forensics.Evtx;

namespace LastLogon.Forensics.Tests;

internal static class EngineModuleTests
{
    internal const string CleanSecurityXml = """
        <Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
              <EventID>4624</EventID><EventRecordID>10</EventRecordID>
              <TimeCreated SystemTime="2026-11-15T10:00:00Z" /><Channel>Security</Channel>
            </System>
            <EventData>
              <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
              <Data Name="TargetUserName">jdoe</Data>
              <Data Name="TargetDomainName">CORP</Data>
              <Data Name="TargetLogonId">0x77</Data>
              <Data Name="LogonType">10</Data>
              <Data Name="IpAddress">10.0.0.42</Data>
            </EventData>
          </Event>
        </Events>
        """;

    public static void Run(TestRunner runner)
    {
        runner.Test("Engine: a bundle that was verified and read completely says Integrity OK", () =>
            WithBundle(
                writer => writer.AddArtifact("PC-OK", EvidenceArtifactKind.EvtxSecurity, "Security.xml", Utf8(CleanSecurityXml)),
                dir =>
                {
                    var report = ForensicCaseEngine.Analyze(dir);

                    TestAssert.True(report.IsIntegrityVerified, "a verified bundle that was read completely has nothing against it");
                    TestAssert.True(report.IntegrityBannerText.StartsWith("Integrity OK"), report.IntegrityBannerText);
                }));

        // A log that could not be read says nothing about log clears or gaps, so a case that contains one
        // must not read as clean.
        runner.Test("Engine: a log that could not be parsed is an integrity finding and not a clean case", () =>
            WithBundle(
                writer => writer.AddArtifact("PC-BIN", EvidenceArtifactKind.EvtxSecurity, "Security.evtx", Utf8("ElfFile\0")),
                dir =>
                {
                    var report = ForensicCaseEngine.Analyze(dir, new FakeEvtxReader("no binary EVTX backend is enabled"));

                    var finding = report.IntegrityFindings.Single(f => f.Kind == IntegrityFindingKind.ParseIncomplete);
                    TestAssert.Equal(IntegritySeverity.Warning, finding.Severity);
                    TestAssert.True(finding.Details.Contains("no binary EVTX backend"), finding.Details);
                    TestAssert.True(!report.IsIntegrityVerified, "a case that was not read completely is not verified");
                    TestAssert.True(report.IntegrityBannerText.StartsWith("INTEGRITY ALERT"), report.IntegrityBannerText);
                }));

        // A Security or System log of a computer that has been running is never empty. The RDP logs of a
        // computer that nobody connected to are, and flagging them would teach the operator to ignore the banner.
        runner.Test("Engine: a Security log without events is a finding even without a warning, an empty RDP log is not", () =>
            WithBundle(
                writer =>
                {
                    writer.AddArtifact("PC-EMPTY", EvidenceArtifactKind.EvtxSecurity, "Security.evtx", Utf8("x"));
                    writer.AddArtifact("PC-EMPTY", EvidenceArtifactKind.EvtxRdpLocalSessionManager, "RDP-LSM.evtx", Utf8("x"));
                },
                dir =>
                {
                    var report = ForensicCaseEngine.Analyze(dir, new FakeEvtxReader(warning: null));

                    var finding = report.IntegrityFindings.Single(f => f.Kind == IntegrityFindingKind.ParseIncomplete);
                    TestAssert.Equal(nameof(EvidenceArtifactKind.EvtxSecurity), finding.Channel);
                }));

        // One artifact that makes the reader fail must not end the analysis of the others: whoever controls the
        // content of a single log of the case would otherwise decide that the whole case cannot be analyzed.
        runner.Test("Engine: an artifact that cannot be read is a finding and the other artifacts are still analyzed", () =>
            WithBundle(
                writer =>
                {
                    writer.AddArtifact("PC-BAD", EvidenceArtifactKind.EvtxSecurity, "Security.xml", Utf8(CleanSecurityXml));
                    writer.AddArtifact("PC-GOOD", EvidenceArtifactKind.EvtxSecurity, "Security.xml", Utf8(CleanSecurityXml));
                },
                dir =>
                {
                    var report = ForensicCaseEngine.Analyze(dir, new FailingEvtxReader("PC-BAD"));

                    TestAssert.Equal(1, report.Entries.Count);
                    var finding = report.IntegrityFindings.Single(f => f.Kind == IntegrityFindingKind.ParseIncomplete);
                    TestAssert.Equal("PC-BAD", finding.Host);
                    TestAssert.True(finding.Details.Contains("boom"), finding.Details);
                }));

        // A host that is missing from the bundle says nothing about itself. A case that was asked to cover it must
        // not read as complete.
        runner.Test("Engine: a bundle that lists no artifacts is not verified", () =>
            WithBundle(
                writer => { },
                dir =>
                {
                    var report = ForensicCaseEngine.Analyze(dir);

                    TestAssert.True(!report.IsIntegrityVerified, "nothing was verified, because there was nothing in it");
                    TestAssert.True(report.IntegrityBannerText.StartsWith("INTEGRITY UNKNOWN"), report.IntegrityBannerText);
                }));

        // The text of an export is decoded here and not by the XML reader, so text that is not valid in its encoding
        // has to be reported and never replaced: a replacement character in the name of an account is a silent
        // change to the evidence.
        runner.Test("Engine: text that is not valid in the encoding of the export is a finding and is never replaced", () =>
        {
            var latin1Body = Encoding.Latin1.GetBytes(CleanSecurityXml.Replace("jdoe", "zoë"));

            foreach (var declaration in new[]
            {
                string.Empty,
                "<?xml version=\"1.0\" encoding=\"no-such-encoding\"?>",
                "<?xml version=\"1.0\" encoding=\"us-ascii\"?>"
            })
            {
                var dir = Path.Combine(Path.GetTempPath(), "ll-enc-" + Guid.NewGuid().ToString("N"));
                try
                {
                    Directory.CreateDirectory(Path.Combine(dir, "WS-ENC"));
                    File.WriteAllBytes(
                        Path.Combine(dir, "WS-ENC", "Security.xml"),
                        Encoding.Latin1.GetBytes(declaration).Concat(latin1Body).ToArray());

                    var report = ForensicCaseEngine.Analyze(dir);

                    TestAssert.True(
                        report.IntegrityFindings.Any(f => f.Kind == IntegrityFindingKind.ParseIncomplete),
                        "an export that is not valid in its encoding has to be flagged: " + declaration);
                    TestAssert.True(
                        report.Entries.All(entry => !entry.RawFields.Values.Any(value => value.Contains('\uFFFD'))),
                        "a character was replaced without a word: " + declaration);
                }
                finally
                {
                    if (Directory.Exists(dir)) Directory.Delete(dir, true);
                }
            }
        });

        runner.Test("Engine: a folder without manifest.json says INTEGRITY UNKNOWN even when nothing was found", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-nomanifest-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "WS-09"));
                File.WriteAllText(Path.Combine(dir, "WS-09", "Security.xml"), CleanSecurityXml);

                var report = ForensicCaseEngine.Analyze(dir);

                TestAssert.Equal(0, report.IntegrityFindings.Count);
                TestAssert.True(!report.IsIntegrityVerified, "nothing proves that the files are unchanged");
                TestAssert.True(report.IntegrityBannerText.StartsWith("INTEGRITY UNKNOWN"), report.IntegrityBannerText);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // The name of a folder is chosen by whoever made the folder, and it is shown as the host of the events in it.
        runner.Test("Engine: the names of the folders of a case are made printable before they are shown as hosts", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-hostile-" + Guid.NewGuid().ToString("N"));
            try
            {
                var hostDir = Path.Combine(dir, "WS\u202E07");
                Directory.CreateDirectory(hostDir);
                File.WriteAllText(Path.Combine(hostDir, "Security.xml"), CleanSecurityXml);

                var report = ForensicCaseEngine.Analyze(dir);

                TestAssert.True(report.Entries.Count > 0, "the events of the folder were not read");
                TestAssert.True(report.Entries.All(entry => entry.Host == "WS\uFFFD07"), string.Join(",", report.Entries.Select(entry => entry.Host).Distinct()));
                TestAssert.True(report.Artifacts.All(artifact => artifact.Host == "WS\uFFFD07"), "the host of an artifact was shown as it is");
                TestAssert.True(report.Artifacts.All(artifact => !artifact.RelativePath.Contains('\u202E')), "the path of an artifact was shown as it is");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Engine: analyzes ad-hoc folder with loose Security.xml and ProfileList.reg", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-adhoc-" + Guid.NewGuid().ToString("N"));
            try
            {
                var hostDir = Path.Combine(dir, "WS-07");
                Directory.CreateDirectory(hostDir);

                File.WriteAllText(Path.Combine(hostDir, "Security.xml"), """
                    <Events>
                      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                        <System>
                          <EventID>7001</EventID><EventRecordID>1</EventRecordID>
                          <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>System</Channel>
                        </System>
                        <EventData>
                          <Data Name="UserSid">S-1-5-21-1-2-3-3003</Data>
                          <Data Name="TSId">2</Data>
                        </EventData>
                      </Event>
                      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                        <System>
                          <EventID>1102</EventID><EventRecordID>5</EventRecordID>
                          <TimeCreated SystemTime="2026-11-15T09:00:00Z" /><Channel>Security</Channel>
                        </System>
                        <UserData>
                          <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                            <SubjectUserName>intruder</SubjectUserName>
                          </LogFileCleared>
                        </UserData>
                      </Event>
                    </Events>
                    """);

                File.WriteAllText(Path.Combine(hostDir, "ProfileList.reg"), """
                    Windows Registry Editor Version 5.00

                    [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-3003]
                    "ProfileImagePath"="C:\\Users\\bob"
                    """);

                var report = ForensicCaseEngine.Analyze(dir);
                TestAssert.True(!report.HasManifest, "Ad-hoc folder has no manifest.json");
                TestAssert.Equal(2, report.Artifacts.Count);
                TestAssert.Equal(2, report.Entries.Count);
                TestAssert.Equal(1, report.Profiles.Count);
                TestAssert.Equal(1, report.Sessions.Count);
                TestAssert.Equal("bob", report.Sessions[0].AccountName);
                TestAssert.True(report.HasCriticalIntegrityAlerts, "Must surface critical 1102 alert");
                TestAssert.True(report.IntegrityBannerText.Contains("INTEGRITY ALERT"), "Banner must highlight alert");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });
    }

    internal static MemoryStream Utf8(string text) => new(Encoding.UTF8.GetBytes(text));

    /// <summary>Writes a bundle into a folder of its own, runs the check on it and removes it again.</summary>
    internal static void WithBundle(Action<EvidenceBundleWriter> fill, Action<string> check)
    {
        var dir = Path.Combine(Path.GetTempPath(), "ll-engine-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (var writer = new EvidenceBundleWriter(dir, "ENGINE-CASE", "analyst"))
            {
                fill(writer);
                writer.FinalizeManifest();
            }

            check(dir);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    /// <summary>A reader that finds no event and, when it is given one, says why.</summary>
    private sealed class FakeEvtxReader(string? warning) : IEvtxRecordReader
    {
        public IEnumerable<RawEventXml> ReadEvents(
            Stream stream,
            string host,
            string channelHint,
            string? artifactSha256,
            Action<string>? onParseError = null)
        {
            if (warning is not null) onParseError?.Invoke(warning);
            yield break;
        }
    }

    /// <summary>A reader that fails on the artifacts of one host and reads the others as XML.</summary>
    private sealed class FailingEvtxReader(string failingHost) : IEvtxRecordReader
    {
        private readonly XmlEvtxRecordReader _xml = new();

        public IEnumerable<RawEventXml> ReadEvents(
            Stream stream,
            string host,
            string channelHint,
            string? artifactSha256,
            Action<string>? onParseError = null)
        {
            if (host == failingHost) throw new InvalidOperationException("boom");

            foreach (var raw in _xml.ReadEvents(stream, host, channelHint, artifactSha256, onParseError))
                yield return raw;
        }
    }
}
