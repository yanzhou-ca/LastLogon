using System.Security.Cryptography;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Acquisition;
using LastLogon.Forensics.Bundle;
using LastLogon.Forensics.Correlation;
using LastLogon.Forensics.Evtx;
using LastLogon.Forensics.Integrity;
using LastLogon.Forensics.Registry;

namespace LastLogon.Forensics.Engine;

/// <summary>Complete, immutable output of analyzing an evidence bundle or raw forensic artifact folder.</summary>
public sealed record ForensicCaseReport(
    string CaseId,
    string SourcePath,
    bool HasManifest,
    IReadOnlyList<EvidenceArtifact> Artifacts,
    IReadOnlyList<ForensicTimelineEntry> Entries,
    IReadOnlyList<ProfileRegistryRecord> Profiles,
    IReadOnlyList<IntegrityFinding> IntegrityFindings,
    IReadOnlyList<ReconstructedSession> Sessions,
    IReadOnlyList<LateralMovementEdge> MovementEdges,
    IReadOnlyList<FailedLogonBurst> FailedBursts,
    IReadOnlyList<string> ParseWarnings)
{
    public bool HasCriticalIntegrityAlerts
        => IntegrityFindings.Any(f => f.Severity == IntegritySeverity.Critical);

    public bool HasAnyIntegrityAlerts => IntegrityFindings.Count > 0;

    public string IntegrityBannerText
    {
        get
        {
            if (IntegrityFindings.Count == 0)
            {
                return HasManifest
                    ? $"Integrity OK: {Artifacts.Count} artifact(s) verified by SHA-256, no log clears or RecordID gaps detected."
                    : $"No manifest.json (ad-hoc folder): {Artifacts.Count} artifact(s) hashed on read, no log clears or RecordID gaps detected.";
            }

            var critical = IntegrityFindings.Count(f => f.Severity == IntegritySeverity.Critical);
            var warning = IntegrityFindings.Count(f => f.Severity == IntegritySeverity.Warning);
            return $"INTEGRITY ALERT: {critical} critical, {warning} warning finding(s) — {IntegrityFindings[0].Details}";
        }
    }
}

/// <summary>
/// High-level DFIR orchestration engine shared by both <c>LastLogon.Cli</c> and the WPF UI.
/// Supports finalized evidence bundles (with <c>manifest.json</c> SHA-256 verification) as well as
/// ad-hoc directories of raw <c>.evtx</c>, <c>.xml</c>, and <c>.reg</c> files.
/// </summary>
public static class ForensicCaseEngine
{
    public static ForensicCaseReport Analyze(
        string directoryPath,
        IEvtxRecordReader? evtxReader = null,
        IProfileRegistryReader? registryReader = null,
        IntegrityOptions? integrityOptions = null)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
            throw new ArgumentException("Directory path is required.", nameof(directoryPath));

        var fullDir = Path.GetFullPath(directoryPath);
        if (!Directory.Exists(fullDir))
            throw new DirectoryNotFoundException($"Directory not found: {fullDir}");

        var evtx = evtxReader ?? new AutoDetectEvtxRecordReader();
        var reg = registryReader ?? new OfflineProfileListReader();
        var manifestPath = Path.Combine(fullDir, EvidenceBundleWriter.ManifestFileName);

        return File.Exists(manifestPath)
            ? AnalyzeBundle(fullDir, evtx, reg, integrityOptions)
            : AnalyzeAdHocFolder(fullDir, evtx, reg, integrityOptions);
    }

    public static void WriteReports(ForensicCaseReport report, string outputDirectory)
    {
        ArgumentNullException.ThrowIfNull(report);
        Directory.CreateDirectory(outputDirectory);

        File.WriteAllText(Path.Combine(outputDirectory, "timeline.csv"), ForensicExporter.ToTimelineCsv(report.Entries));
        File.WriteAllText(Path.Combine(outputDirectory, "timeline.jsonl"), ForensicExporter.ToTimelineJsonl(report.Entries));
        File.WriteAllText(Path.Combine(outputDirectory, "integrity.json"), ForensicExporter.ToIntegrityJson(report.IntegrityFindings));
        File.WriteAllText(Path.Combine(outputDirectory, "sessions.json"), ForensicExporter.ToSessionsJson(report.Sessions));
    }

    public static async Task<(IReadOnlyList<ArtifactAcquireResult> AcquireResults, ForensicCaseReport Report)> AcquireAndAnalyzeAsync(
        IEnumerable<string> hosts,
        string bundleDirectory,
        string caseId,
        CancellationToken cancellationToken,
        IRemoteArtifactSource? source = null,
        IEvtxRecordReader? evtxReader = null,
        IProfileRegistryReader? registryReader = null)
    {
        var acquirer = new ForensicAcquirer(source ?? new SmbRemoteArtifactSource());
        IReadOnlyList<ArtifactAcquireResult> results;
        using (var writer = new EvidenceBundleWriter(bundleDirectory, caseId))
        {
            results = await acquirer.AcquireAsync(hosts, writer, cancellationToken).ConfigureAwait(false);
            writer.FinalizeManifest();
        }

        var report = Analyze(bundleDirectory, evtxReader, registryReader);
        return (results, report);
    }

    private static ForensicCaseReport AnalyzeBundle(
        string bundleDir,
        IEvtxRecordReader evtxReader,
        IProfileRegistryReader registryReader,
        IntegrityOptions? integrityOptions)
    {
        var bundle = new EvidenceBundleReader(bundleDir);
        var hashFindings = bundle.VerifyHashes();
        var entries = new List<ForensicTimelineEntry>();
        var profiles = new List<ProfileRegistryRecord>();
        var warnings = new List<string>();

        foreach (var artifact in bundle.Manifest.Artifacts)
        {
            using var stream = bundle.OpenRead(artifact);
            if (artifact.Kind == EvidenceArtifactKind.RegistrySoftwareHive)
            {
                profiles.AddRange(registryReader.ReadProfileList(stream, artifact.Host, warnings.Add));
                continue;
            }

            foreach (var raw in evtxReader.ReadEvents(stream, artifact.Host, ChannelHintFor(artifact.Kind), artifact.Sha256, warnings.Add))
            {
                var entry = ForensicEventNormalizer.TryNormalize(raw, warnings.Add);
                if (entry is not null) entries.Add(entry);
            }
        }

        return BuildReport(
            bundle.Manifest.CaseId,
            bundleDir,
            hasManifest: true,
            bundle.Manifest.Artifacts,
            entries,
            profiles,
            hashFindings,
            warnings,
            integrityOptions);
    }

    private static ForensicCaseReport AnalyzeAdHocFolder(
        string folderDir,
        IEvtxRecordReader evtxReader,
        IProfileRegistryReader registryReader,
        IntegrityOptions? integrityOptions)
    {
        var artifacts = new List<EvidenceArtifact>();
        var entries = new List<ForensicTimelineEntry>();
        var profiles = new List<ProfileRegistryRecord>();
        var warnings = new List<string>();
        var defaultHost = Path.GetFileName(folderDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (string.IsNullOrWhiteSpace(defaultHost)) defaultHost = "OFFLINE-HOST";

        foreach (var file in Directory.EnumerateFiles(folderDir, "*", SearchOption.AllDirectories))
        {
            var ext = Path.GetExtension(file);
            var fileName = Path.GetFileName(file);
            var isReg = ext.Equals(".reg", StringComparison.OrdinalIgnoreCase)
                        || fileName.Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase);
            var isLog = ext.Equals(".evtx", StringComparison.OrdinalIgnoreCase)
                        || ext.Equals(".xml", StringComparison.OrdinalIgnoreCase);

            if (!isReg && !isLog) continue;

            var rel = Path.GetRelativePath(folderDir, file).Replace('\\', '/');
            var parentName = Path.GetFileName(Path.GetDirectoryName(file) ?? string.Empty);
            var host = string.IsNullOrWhiteSpace(parentName) || string.Equals(parentName, defaultHost, StringComparison.OrdinalIgnoreCase)
                ? defaultHost
                : parentName;

            var kind = isReg ? EvidenceArtifactKind.RegistrySoftwareHive : InferArtifactKind(fileName);
            var info = new FileInfo(file);
            var sha = ComputeSha256(file);
            var artifact = new EvidenceArtifact(host, kind, rel, info.Length, sha, DateTimeOffset.UtcNow, file);
            artifacts.Add(artifact);

            using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (isReg)
            {
                profiles.AddRange(registryReader.ReadProfileList(stream, host, warnings.Add));
                continue;
            }

            foreach (var raw in evtxReader.ReadEvents(stream, host, ChannelHintFor(kind), sha, warnings.Add))
            {
                var entry = ForensicEventNormalizer.TryNormalize(raw, warnings.Add);
                if (entry is not null) entries.Add(entry);
            }
        }

        return BuildReport(
            $"ADHOC-{defaultHost}",
            folderDir,
            hasManifest: false,
            artifacts,
            entries,
            profiles,
            Array.Empty<IntegrityFinding>(),
            warnings,
            integrityOptions);
    }

    private static ForensicCaseReport BuildReport(
        string caseId,
        string sourcePath,
        bool hasManifest,
        IReadOnlyList<EvidenceArtifact> artifacts,
        List<ForensicTimelineEntry> entries,
        List<ProfileRegistryRecord> profiles,
        IReadOnlyList<IntegrityFinding> hashFindings,
        List<string> warnings,
        IntegrityOptions? integrityOptions)
    {
        var ordered = entries.OrderBy(e => e.TimeUtc).ThenBy(e => e.EventRecordId ?? 0).ToList();
        var integrity = hashFindings
            .Concat(IntegrityAnalyzer.Analyze(ordered, integrityOptions))
            .OrderByDescending(f => f.Severity)
            .ThenBy(f => f.TimeUtc ?? DateTimeOffset.MinValue)
            .ToList();
        var sessions = SessionReconstructor.Reconstruct(ordered, profiles);
        var edges = LateralMovementAnalyzer.BuildMovementGraph(ordered);
        var bursts = LateralMovementAnalyzer.DetectFailedLogonBursts(ordered);

        return new ForensicCaseReport(
            caseId,
            sourcePath,
            hasManifest,
            artifacts,
            ordered,
            profiles,
            integrity,
            sessions,
            edges,
            bursts,
            warnings);
    }

    internal static EvidenceArtifactKind InferArtifactKind(string fileName)
    {
        if (fileName.Contains("Security", StringComparison.OrdinalIgnoreCase)) return EvidenceArtifactKind.EvtxSecurity;
        if (fileName.Contains("LocalSessionManager", StringComparison.OrdinalIgnoreCase)) return EvidenceArtifactKind.EvtxRdpLocalSessionManager;
        if (fileName.Contains("RemoteConnectionManager", StringComparison.OrdinalIgnoreCase)) return EvidenceArtifactKind.EvtxRdpRemoteConnectionManager;
        if (fileName.Contains("Profile", StringComparison.OrdinalIgnoreCase)) return EvidenceArtifactKind.EvtxUserProfileService;
        if (fileName.Contains("System", StringComparison.OrdinalIgnoreCase)) return EvidenceArtifactKind.EvtxSystem;
        return EvidenceArtifactKind.EvtxOther;
    }

    private static string ChannelHintFor(EvidenceArtifactKind kind) => kind switch
    {
        EvidenceArtifactKind.EvtxSecurity => ForensicEventNormalizer.SecurityChannel,
        EvidenceArtifactKind.EvtxSystem => ForensicEventNormalizer.SystemChannel,
        EvidenceArtifactKind.EvtxUserProfileService => ForensicEventNormalizer.UserProfileServiceChannel,
        EvidenceArtifactKind.EvtxRdpLocalSessionManager => ForensicEventNormalizer.RdpLocalSessionManagerChannel,
        EvidenceArtifactKind.EvtxRdpRemoteConnectionManager => ForensicEventNormalizer.RdpRemoteConnectionManagerChannel,
        _ => "Unknown"
    };

    private static string ComputeSha256(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }
}
