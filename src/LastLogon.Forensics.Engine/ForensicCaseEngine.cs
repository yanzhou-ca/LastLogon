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

    /// <summary>
    /// True only when nothing is against the case and something proves it: the bundle has artifacts, and
    /// they match the hashes recorded when they were acquired. A folder without <c>manifest.json</c> has
    /// nothing to match them against, and a manifest without artifacts has nothing to verify, so what
    /// was found in either cannot be called clean.
    /// </summary>
    public bool IsIntegrityVerified => HasManifest && Artifacts.Count > 0 && IntegrityFindings.Count == 0;

    public string IntegrityBannerText
    {
        get
        {
            if (IntegrityFindings.Count == 0)
            {
                if (!HasManifest)
                    return $"INTEGRITY UNKNOWN: there is no manifest.json, so nothing proves that the {Artifacts.Count} artifact(s) are unchanged. No log clears or RecordID gaps were detected in them.";

                return Artifacts.Count == 0
                    ? "INTEGRITY UNKNOWN: the manifest lists no artifacts, so there was nothing to verify."
                    : $"Integrity OK: {Artifacts.Count} artifact(s) verified by SHA-256 and read completely, no log clears or RecordID gaps detected.";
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
        return (results, WithAcquisitionFindings(report, results));
    }

    /// <summary>
    /// The report with a finding for every host that could not be acquired completely. The bundle holds
    /// only what was acquired, so a host that is missing from it says nothing about itself, and a case
    /// must not read as complete when a host that it was asked to cover is not in it.
    /// </summary>
    private static ForensicCaseReport WithAcquisitionFindings(
        ForensicCaseReport report,
        IReadOnlyList<ArtifactAcquireResult> results)
    {
        var findings = results
            .GroupBy(result => result.Host, StringComparer.OrdinalIgnoreCase)
            .Where(host => host.Any(result => result.Status != ArtifactAcquireStatus.Acquired))
            .Select(host =>
            {
                var failed = host.Where(result => result.Status != ArtifactAcquireStatus.Acquired).ToList();
                var reasons = failed
                    .GroupBy(result => (result.Status, result.Message))
                    .Select(group => $"{string.Join(", ", group.Select(result => result.OutputFileName))}: {group.Key.Status}"
                                     + (string.IsNullOrEmpty(group.Key.Message) ? string.Empty : $" ({group.Key.Message})"));
                return new IntegrityFinding(
                    IntegritySeverity.Warning,
                    IntegrityFindingKind.AcquisitionIncomplete,
                    host.Key,
                    "Acquisition",
                    null,
                    $"{failed.Count} of {host.Count()} artifact(s) of {host.Key} were not acquired. {string.Join("; ", reasons)}",
                    Array.Empty<long>());
            })
            .ToList();

        if (findings.Count == 0) return report;

        return report with
        {
            IntegrityFindings = report.IntegrityFindings
                .Concat(findings)
                .OrderByDescending(finding => finding.Severity)
                .ThenBy(finding => finding.TimeUtc ?? DateTimeOffset.MinValue)
                .ToList()
        };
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
        var readFindings = new List<IntegrityFinding>();

        foreach (var artifact in bundle.Manifest.Artifacts)
        {
            ReadArtifact(artifact, () => bundle.OpenRead(artifact), evtxReader, registryReader, entries, profiles, warnings, readFindings);
        }

        return BuildReport(
            bundle.Manifest.CaseId,
            bundleDir,
            hasManifest: true,
            bundle.Manifest.Artifacts,
            entries,
            profiles,
            hashFindings.Concat(readFindings).ToList(),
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
        var readFindings = new List<IntegrityFinding>();
        var defaultHost = Show(Path.GetFileName(folderDir.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)));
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

            // The names of the folders and files are chosen by whoever made them, and they are shown as hosts and
            // paths, so the descriptor of the artifact holds them printable. The file is opened by its own path below.
            var rel = Show(Path.GetRelativePath(folderDir, file).Replace('\\', '/'));
            var parentName = Show(Path.GetFileName(Path.GetDirectoryName(file) ?? string.Empty));
            var host = string.IsNullOrWhiteSpace(parentName) || string.Equals(parentName, defaultHost, StringComparison.OrdinalIgnoreCase)
                ? defaultHost
                : parentName;

            var kind = isReg ? EvidenceArtifactKind.RegistrySoftwareHive : InferArtifactKind(fileName);
            var info = new FileInfo(file);
            var sha = ComputeSha256(file);
            var artifact = new EvidenceArtifact(host, kind, rel, info.Length, sha, DateTimeOffset.UtcNow, Show(file));
            artifacts.Add(artifact);

            ReadArtifact(
                artifact,
                () => new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete),
                evtxReader,
                registryReader,
                entries,
                profiles,
                warnings,
                readFindings);
        }

        return BuildReport(
            $"ADHOC-{defaultHost}",
            folderDir,
            hasManifest: false,
            artifacts,
            entries,
            profiles,
            readFindings,
            warnings,
            integrityOptions);
    }

    /// <summary>
    /// Reads one artifact into the case. Whatever goes wrong with it is a warning for that artifact, and so a
    /// finding, and never an exception: whoever controls the content of a single log of a case would otherwise
    /// decide that the whole case cannot be analyzed.
    /// </summary>
    private static void ReadArtifact(
        EvidenceArtifact artifact,
        Func<Stream> open,
        IEvtxRecordReader evtxReader,
        IProfileRegistryReader registryReader,
        List<ForensicTimelineEntry> entries,
        List<ProfileRegistryRecord> profiles,
        List<string> warnings,
        List<IntegrityFinding> readFindings)
    {
        var entriesBefore = entries.Count;
        var warningsBefore = warnings.Count;

        try
        {
            using var stream = open();
            if (artifact.Kind == EvidenceArtifactKind.RegistrySoftwareHive)
            {
                profiles.AddRange(registryReader.ReadProfileList(stream, artifact.Host, warnings.Add));
            }
            else
            {
                foreach (var raw in evtxReader.ReadEvents(stream, artifact.Host, ChannelHintFor(artifact.Kind), artifact.Sha256, warnings.Add))
                {
                    var entry = ForensicEventNormalizer.TryNormalize(raw, warnings.Add);
                    if (entry is not null) entries.Add(entry);
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            warnings.Add($"'{artifact.RelativePath}' on {artifact.Host} could not be read: {ex.GetType().Name}: {ex.Message}");
        }

        if (FindingForIncompleteRead(artifact, entries.Count - entriesBefore, warnings, warningsBefore) is { } incomplete)
            readFindings.Add(incomplete);
    }

    /// <summary>
    /// The finding for an artifact that could not be read completely, or null when it could. A log
    /// that was not read says nothing about log clears or gaps, so it must not leave the case looking
    /// clean.
    /// </summary>
    private static IntegrityFinding? FindingForIncompleteRead(
        EvidenceArtifact artifact,
        int eventsRead,
        IReadOnlyList<string> warnings,
        int warningsBefore)
    {
        var problems = warnings.Count - warningsBefore;

        // A Security or System log of a computer that has been running is never empty. The RDP and
        // profile logs of a computer that nobody connected to or logged on to are, so an empty one of
        // those is not held against the case.
        var emptyWithoutAWord = problems == 0 && eventsRead == 0
            && (artifact.Kind is EvidenceArtifactKind.EvtxSecurity or EvidenceArtifactKind.EvtxSystem);
        if (problems == 0 && !emptyWithoutAWord) return null;

        var details = problems > 0
            ? $"{problems} problem(s) reading '{artifact.RelativePath}', {eventsRead} event(s) read; the first: {warnings[warningsBefore]}"
            : $"No event could be read from '{artifact.RelativePath}'. A {artifact.Kind} log is not empty on a computer that has been running, so this one is empty, not supported or damaged.";

        return new IntegrityFinding(
            IntegritySeverity.Warning,
            IntegrityFindingKind.ParseIncomplete,
            artifact.Host,
            artifact.Kind.ToString(),
            null,
            details,
            Array.Empty<long>());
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

    private static string Show(string text) => SafeText.Printable(text, keepLineBreaks: false);
}
