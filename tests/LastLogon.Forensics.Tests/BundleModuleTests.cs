using System.Globalization;
using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Bundle;

namespace LastLogon.Forensics.Tests;

internal static class BundleModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Bundle: write, read, and verify clean SHA-256 hashes", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var writer = new EvidenceBundleWriter(dir, "CASE-001", "analyst"))
                {
                    using var ms = new MemoryStream(Encoding.UTF8.GetBytes("<Event />"));
                    var artifact = writer.AddArtifact("PC-01", EvidenceArtifactKind.EvtxSecurity, "Security.xml", ms);
                    TestAssert.True(artifact.Sha256.Length == 64, "SHA-256 should be 64 hex chars");
                    writer.FinalizeManifest();
                }

                var reader = new EvidenceBundleReader(dir);
                TestAssert.Equal("CASE-001", reader.Manifest.CaseId);
                TestAssert.Equal(0, reader.VerifyHashes().Count);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Bundle: detects 1-byte tampering via SHA-256 mismatch", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-tamper-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var writer = new EvidenceBundleWriter(dir, "CASE-002"))
                {
                    using var ms = new MemoryStream(Encoding.UTF8.GetBytes("original-bytes"));
                    writer.AddArtifact("PC-01", EvidenceArtifactKind.EvtxSecurity, "Security.xml", ms);
                    writer.FinalizeManifest();
                }

                // Tamper with 1 byte on disk
                var file = Path.Combine(dir, "raw", "PC-01", "Security.xml");
                File.WriteAllText(file, "original-byteX");

                var reader = new EvidenceBundleReader(dir);
                var findings = reader.VerifyHashes();
                TestAssert.Equal(1, findings.Count);
                TestAssert.Equal(IntegrityFindingKind.HashMismatch, findings[0].Kind);
                TestAssert.Equal(IntegritySeverity.Critical, findings[0].Severity);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Bundle: rejects path traversal in host or filename", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-trav-" + Guid.NewGuid().ToString("N"));
            try
            {
                using var writer = new EvidenceBundleWriter(dir, "CASE-003");
                using var ms = new MemoryStream(Encoding.UTF8.GetBytes("x"));
                TestAssert.Throws<ArgumentException>(() =>
                    writer.AddArtifact("../evil", EvidenceArtifactKind.EvtxOther, "a.xml", ms));
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // manifest.json comes with the bundle, and a bundle can come from anybody. Its text is put on a screen, so it is
        // made printable when it is read. A path that was changed that way names a file that is not there, which is a
        // finding: it never opens a different file.
        runner.Test("Bundle: the text of a manifest is made printable when it is read", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-hostile-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), """
                    {
                      "schemaVersion": "1.0",
                      "caseId": "C-\u202EEVIL",
                      "createdUtc": "2026-11-15T00:00:00+00:00",
                      "acquiredBy": "ana\u001b[2Klyst",
                      "artifacts": [
                        {
                          "host": "PC\u202E01",
                          "kind": "EvtxSecurity",
                          "relativePath": "raw/PC/Sec\u202Eurity.xml",
                          "sizeBytes": 1,
                          "sha256": "00",
                          "acquiredUtc": "2026-11-15T00:00:00+00:00",
                          "originalSourcePath": "\\\\PC\\C$\\Win\u200Bdows\\Security.evtx"
                        }
                      ]
                    }
                    """);

                var reader = new EvidenceBundleReader(dir);
                var artifact = reader.Manifest.Artifacts.Single();
                var findings = reader.VerifyHashes();

                TestAssert.Equal("C-\uFFFDEVIL", reader.Manifest.CaseId);
                TestAssert.Equal("ana\u241B[2Klyst", reader.Manifest.AcquiredBy);
                TestAssert.Equal("PC\uFFFD01", artifact.Host);
                TestAssert.Equal("raw/PC/Sec\uFFFDurity.xml", artifact.RelativePath);
                TestAssert.Equal("\\\\PC\\C$\\Win\uFFFDdows\\Security.evtx", artifact.OriginalSourcePath);
                TestAssert.Equal(1, findings.Count);
                TestAssert.Equal(IntegrityFindingKind.MissingArtifact, findings[0].Kind);
                TestAssert.True(!findings[0].Details.Contains('\u202E'), findings[0].Details);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // The bundle holds only what was acquired. What could not be acquired has to be in the manifest too: the bundle is
        // analyzed again later, by a person or a script that never saw the acquisition, and a case in which the Security log
        // of a computer is missing must not read as complete there.
        runner.Test("Bundle: what could not be acquired is recorded in the manifest and reported when the bundle is read again", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-gap-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var writer = new EvidenceBundleWriter(dir, "CASE-GAP", "analyst"))
                {
                    using var ms = new MemoryStream(Encoding.UTF8.GetBytes("<Event />"));
                    writer.AddArtifact("PC-GAP", EvidenceArtifactKind.EvtxSystem, "System.evtx", ms);
                    writer.RecordNotAcquired(new NotAcquiredArtifact(
                        "PC-GAP", EvidenceArtifactKind.EvtxSecurity, "Security.evtx", "AccessDenied", "Access to the path is denied."));
                    writer.FinalizeManifest();
                }

                var reader = new EvidenceBundleReader(dir);
                var findings = reader.AcquisitionGaps();

                // What is in the bundle is unchanged: the hashes are fine, and the gap is a finding of its own.
                TestAssert.Equal(0, reader.VerifyHashes().Count);
                TestAssert.Equal(1, findings.Count);
                TestAssert.Equal(IntegrityFindingKind.AcquisitionIncomplete, findings[0].Kind);
                TestAssert.Equal(IntegritySeverity.Warning, findings[0].Severity);
                TestAssert.Equal("PC-GAP", findings[0].Host);
                TestAssert.True(
                    findings[0].Details.Contains("1 of 2 artifact(s) of PC-GAP") && findings[0].Details.Contains("Security.evtx") && findings[0].Details.Contains("AccessDenied"),
                    findings[0].Details);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Bundle: a manifest that was written after the gaps were recorded says that nothing is missing", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-nogap-" + Guid.NewGuid().ToString("N"));
            try
            {
                using (var writer = new EvidenceBundleWriter(dir, "CASE-FULL", "analyst"))
                {
                    using var ms = new MemoryStream(Encoding.UTF8.GetBytes("<Event />"));
                    writer.AddArtifact("PC-FULL", EvidenceArtifactKind.EvtxSecurity, "Security.evtx", ms);
                    writer.FinalizeManifest();
                }

                var reader = new EvidenceBundleReader(dir);

                // An empty list is a statement. A manifest from before the list existed has none, and says nothing.
                TestAssert.True(reader.Manifest.NotAcquired is { Count: 0 }, "the list is written even when nothing is missing");
                TestAssert.Equal(0, reader.AcquisitionGaps().Count);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Bundle: a manifest from before the gaps were recorded still reads, and says nothing about them", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-legacy-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), """
                    {
                      "schemaVersion": "1.0",
                      "caseId": "C-OLD",
                      "createdUtc": "2026-11-15T00:00:00+00:00",
                      "acquiredBy": "analyst",
                      "artifacts": []
                    }
                    """);

                var reader = new EvidenceBundleReader(dir);

                TestAssert.True(reader.Manifest.NotAcquired is null, "an older manifest has no list");
                TestAssert.Equal(0, reader.AcquisitionGaps().Count);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Bundle: the text of a gap in a manifest is made printable when it is read", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-gap-hostile-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), """
                    {
                      "schemaVersion": "1.0",
                      "caseId": "C-GAPS",
                      "createdUtc": "2026-11-15T00:00:00+00:00",
                      "acquiredBy": "analyst",
                      "artifacts": [],
                      "notAcquired": [
                        { "host": "PC\u202E01", "kind": "EvtxSecurity", "fileName": "Sec\u001b[2Kurity.evtx", "status": "AccessDenied", "message": "no\u202Eaccess" }
                      ]
                    }
                    """);

                var finding = new EvidenceBundleReader(dir).AcquisitionGaps().Single();

                TestAssert.Equal("PC\uFFFD01", finding.Host);
                TestAssert.True(finding.Details.Contains("Sec\u241B[2Kurity.evtx") && finding.Details.Contains("no\uFFFDaccess"), finding.Details);
                TestAssert.True(!finding.Details.Contains('\u001b') && !finding.Details.Contains('\u202E'), "a character that must not be shown was shown");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Bundle: a manifest with an empty entry where an artifact should be is malformed, and says so", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-bundle-null-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                foreach (var list in new[] { "\"artifacts\": [null]", "\"artifacts\": [], \"notAcquired\": [null]" })
                {
                    File.WriteAllText(Path.Combine(dir, "manifest.json"),
                        "{ \"schemaVersion\": \"1.0\", \"caseId\": \"C-NULL\", \"createdUtc\": \"2026-11-15T00:00:00+00:00\", \"acquiredBy\": \"analyst\", " + list + " }");

                    // An error that says what is wrong with the file, and not a crash of the program that reads it.
                    TestAssert.Throws<FormatException>(() => new EvidenceBundleReader(dir));
                }
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Exporter: uses InvariantCulture and neutralizes CSV formula injection", () =>
        {
            var prev = CultureInfo.CurrentCulture;
            try
            {
                CultureInfo.CurrentCulture = new CultureInfo("th-TH");
                var entry = new ForensicTimelineEntry(
                    new DateTimeOffset(2026, 11, 15, 10, 30, 0, TimeSpan.Zero),
                    "PC-01", "Security", 4624, 100, ForensicEventCategory.LogonSuccess,
                    "S-1-5-21-1-2-3-1001", "=HYPERLINK(\"http://evil\")", "CORP",
                    "2", "0x123", 10, "10.0.0.5", "JUMP-01", null, "abc123",
                    new Dictionary<string, string>());

                var csv = ForensicExporter.ToTimelineCsv(new[] { entry });
                TestAssert.True(csv.Contains("2026-11-15T10:30:00.0000000+00:00"), "ISO-8601 UTC timestamp required");
                TestAssert.True(csv.Contains("\"'=HYPERLINK("), "Formula prefix must be neutralized");

                var jsonl = ForensicExporter.ToTimelineJsonl(new[] { entry });
                TestAssert.True(jsonl.Contains("\"logonSuccess\"".ToLowerInvariant()) || jsonl.Contains("LogonSuccess"), "JSONL must serialize enum");
            }
            finally
            {
                CultureInfo.CurrentCulture = prev;
            }
        });
    }
}
