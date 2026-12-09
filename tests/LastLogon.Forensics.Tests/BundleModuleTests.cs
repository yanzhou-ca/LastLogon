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
