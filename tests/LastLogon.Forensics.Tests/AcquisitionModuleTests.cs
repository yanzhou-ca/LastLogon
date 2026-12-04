using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Acquisition;
using LastLogon.Forensics.Bundle;
using LastLogon.Forensics.Evtx;

namespace LastLogon.Forensics.Tests;

internal static class AcquisitionModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Acquisition: short-circuits offline hosts and preserves partial success on locked files", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-acq-" + Guid.NewGuid().ToString("N"));
            try
            {
                var fakeSource = new FakeRemoteSource();
                var acquirer = new ForensicAcquirer(fakeSource, maxParallelHosts: 2);
                var targets = new[]
                {
                    new ArtifactTarget(EvidenceArtifactKind.EvtxSecurity, "Security.evtx", @"Windows\System32\winevt\Logs\Security.evtx"),
                    new ArtifactTarget(EvidenceArtifactKind.EvtxSystem, "System.evtx", @"Windows\System32\winevt\Logs\System.evtx")
                };

                IReadOnlyList<ArtifactAcquireResult> results;
                using (var writer = new EvidenceBundleWriter(dir, "ACQ-CASE", "responder"))
                {
                    results = acquirer
                        .AcquireAsync(new[] { "OFFLINE-PC", "ONLINE-PC" }, writer, CancellationToken.None, targets)
                        .GetAwaiter().GetResult();
                    writer.FinalizeManifest();
                }

                // Offline host never opened any files
                TestAssert.Equal(0, fakeSource.OfflineOpenAttempts);
                TestAssert.Equal(2, results.Count(r => r.Host == "OFFLINE-PC" && r.Status == ArtifactAcquireStatus.HostOffline));

                // Online host: Security.evtx locked (sharing violation), System.evtx acquired cleanly
                TestAssert.Equal(1, results.Count(r => r.Host == "ONLINE-PC" && r.Status == ArtifactAcquireStatus.LockedOrInUse));
                TestAssert.Equal(1, results.Count(r => r.Host == "ONLINE-PC" && r.Status == ArtifactAcquireStatus.Acquired));

                var reader = new EvidenceBundleReader(dir);
                TestAssert.Equal(1, reader.Manifest.Artifacts.Count);
                TestAssert.Equal(0, reader.VerifyHashes().Count);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Evtx: AutoDetectEvtxRecordReader detects ElfFile binary magic and dispatches to pluggable backend", () =>
        {
            var fakeBinary = "ElfFile\0PAYLOAD"u8.ToArray();
            TestAssert.True(AutoDetectEvtxRecordReader.HasBinaryEvtxSignature(fakeBinary), "Must detect ElfFile\\0 magic");

            var customBackend = new FakeBinaryBackend("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>7001</EventID><TimeCreated SystemTime='2026-11-15T01:00:00Z'/><Channel>System</Channel></System></Event>");
            var reader = new AutoDetectEvtxRecordReader(customBackend);

            using var ms = new MemoryStream(fakeBinary);
            var raw = reader.ReadEvents(ms, "PC-BIN", "System", "sha-bin").ToList();
            TestAssert.Equal(1, raw.Count);
            TestAssert.Equal(ForensicEventCategory.LogonSuccess, ForensicEventNormalizer.Normalize(raw[0]).Category);
        });
    }

    private sealed class FakeRemoteSource : IRemoteArtifactSource
    {
        public int OfflineOpenAttempts;

        public Task<bool> IsSmbReachableAsync(string host, TimeSpan timeout, CancellationToken cancellationToken)
            => Task.FromResult(!string.Equals(host, "OFFLINE-PC", StringComparison.OrdinalIgnoreCase));

        public Task<Stream> OpenReadOnlyAsync(string host, string relativeAdminSharePath, CancellationToken cancellationToken)
        {
            if (string.Equals(host, "OFFLINE-PC", StringComparison.OrdinalIgnoreCase))
            {
                Interlocked.Increment(ref OfflineOpenAttempts);
                throw new InvalidOperationException("Offline host must be short-circuited before OpenReadOnlyAsync");
            }

            if (relativeAdminSharePath.EndsWith("Security.evtx", StringComparison.OrdinalIgnoreCase))
            {
                // Simulate Win32 ERROR_SHARING_VIOLATION (0x80070020)
                throw new IOException("The process cannot access the file because it is being used by another process.", unchecked((int)0x80070020));
            }

            return Task.FromResult<Stream>(new MemoryStream(Encoding.UTF8.GetBytes("<Event />")));
        }
    }

    private sealed class FakeBinaryBackend(string emittedXml) : IBinaryEvtxBackend
    {
        public IEnumerable<string> ReadEventXml(Stream binaryEvtxStream, Action<string>? onParseError = null)
        {
            yield return emittedXml;
        }
    }
}
