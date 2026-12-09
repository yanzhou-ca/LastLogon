using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Acquisition;
using LastLogon.Forensics.Bundle;
using LastLogon.Forensics.Engine;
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

        runner.Test("Acquisition: a host that cannot be addressed is reported for that host and the others are still acquired", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-acq-bad-" + Guid.NewGuid().ToString("N"));
            try
            {
                var acquirer = new ForensicAcquirer(new FakeRemoteSource(), maxParallelHosts: 2);
                var targets = new[]
                {
                    new ArtifactTarget(EvidenceArtifactKind.EvtxSystem, "System.evtx", @"Windows\System32\winevt\Logs\System.evtx")
                };

                IReadOnlyList<ArtifactAcquireResult> results;
                using (var writer = new EvidenceBundleWriter(dir, "ACQ-BAD", "responder"))
                {
                    results = acquirer
                        .AcquireAsync(new[] { "NODOMAIN-PC", "ONLINE-PC" }, writer, CancellationToken.None, targets)
                        .GetAwaiter().GetResult();
                    writer.FinalizeManifest();
                }

                var refused = results.Single(r => r.Host == "NODOMAIN-PC");
                TestAssert.Equal(ArtifactAcquireStatus.Error, refused.Status);
                TestAssert.True(refused.Message?.Contains("DNS domain") == true, "the reason has to be shown for that host");
                TestAssert.Equal(ArtifactAcquireStatus.Acquired, results.Single(r => r.Host == "ONLINE-PC").Status);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Acquisition: a host that was not acquired completely is an integrity finding, so the case does not read as complete", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-acq-find-" + Guid.NewGuid().ToString("N"));
            try
            {
                var (_, report) = ForensicCaseEngine
                    .AcquireAndAnalyzeAsync(
                        new[] { "OFFLINE-PC", "ONLINE-PC" }, dir, "ACQ-FIND", CancellationToken.None, new FakeRemoteSource())
                    .GetAwaiter().GetResult();

                // The bundle holds only what was acquired, so what is missing from it has to be said.
                var offline = report.IntegrityFindings.Single(
                    f => f.Kind == IntegrityFindingKind.AcquisitionIncomplete && f.Host == "OFFLINE-PC");
                TestAssert.True(offline.Details.Contains("HostOffline"), offline.Details);

                var locked = report.IntegrityFindings.Single(
                    f => f.Kind == IntegrityFindingKind.AcquisitionIncomplete && f.Host == "ONLINE-PC");
                TestAssert.True(locked.Details.Contains("Security.evtx"), locked.Details);
                TestAssert.True(!report.IsIntegrityVerified, "a case with a host that was not acquired is not verified");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // The report of the acquisition is made once, but the bundle is analyzed again later, by someone who never saw it.
        runner.Test("Acquisition: a bundle that is analyzed again still says what was not acquired", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-acq-again-" + Guid.NewGuid().ToString("N"));
            try
            {
                ForensicCaseEngine
                    .AcquireAndAnalyzeAsync(
                        new[] { "OFFLINE-PC", "ONLINE-PC" }, dir, "ACQ-AGAIN", CancellationToken.None, new FakeRemoteSource())
                    .GetAwaiter().GetResult();

                var report = ForensicCaseEngine.Analyze(dir);

                var offline = report.IntegrityFindings.Single(
                    f => f.Kind == IntegrityFindingKind.AcquisitionIncomplete && f.Host == "OFFLINE-PC");
                TestAssert.True(offline.Details.Contains("HostOffline"), offline.Details);

                var locked = report.IntegrityFindings.Single(
                    f => f.Kind == IntegrityFindingKind.AcquisitionIncomplete && f.Host == "ONLINE-PC");
                TestAssert.True(locked.Details.Contains("Security.evtx") && locked.Details.Contains("LockedOrInUse"), locked.Details);
                TestAssert.True(!report.IsIntegrityVerified, "a case with a host that was not acquired is not verified, whenever it is read");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Acquisition: the origin of an artifact is the path its source reports", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-acq-src-" + Guid.NewGuid().ToString("N"));
            try
            {
                var acquirer = new ForensicAcquirer(new FakeRemoteSource());
                var targets = new[]
                {
                    new ArtifactTarget(EvidenceArtifactKind.EvtxSystem, "System.evtx", @"Windows\System32\winevt\Logs\System.evtx")
                };

                using (var writer = new EvidenceBundleWriter(dir, "ACQ-SRC", "responder"))
                {
                    acquirer.AcquireAsync(new[] { "ONLINE-PC" }, writer, CancellationToken.None, targets)
                        .GetAwaiter().GetResult();
                    writer.FinalizeManifest();
                }

                // The name that was typed is not the name that was connected to, and the bundle has to say
                // which one the evidence came from.
                var artifact = new EvidenceBundleReader(dir).Manifest.Artifacts.Single();
                TestAssert.Equal(@"\\online-pc.fake.test\C$\Windows\System32\winevt\Logs\System.evtx", artifact.OriginalSourcePath);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("Acquisition: the SMB source refuses a name that is not a host name before it connects", () =>
        {
            var source = new SmbRemoteArtifactSource();

            TestAssert.Throws<ArgumentException>(() => source
                .IsSmbReachableAsync("10.1.2.3", TimeSpan.FromMilliseconds(100), CancellationToken.None)
                .GetAwaiter().GetResult());
            TestAssert.Throws<ArgumentException>(() => source
                .OpenReadOnlyAsync(@"\\attacker\share", @"Windows\System32\winevt\Logs\Security.evtx", CancellationToken.None)
                .GetAwaiter().GetResult());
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
        {
            if (string.Equals(host, "NODOMAIN-PC", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("The current DNS domain could not be determined.");

            return Task.FromResult(!string.Equals(host, "OFFLINE-PC", StringComparison.OrdinalIgnoreCase));
        }

        public string DescribeSource(string host, string relativeAdminSharePath)
            => $@"\\{host.ToLowerInvariant()}.fake.test\C$\{relativeAdminSharePath}";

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
