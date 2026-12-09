using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Bundle;

/// <summary>Creates a hashed, chain-of-custody evidence bundle on disk with atomic manifest.json output.</summary>
public sealed class EvidenceBundleWriter : IEvidenceBundleWriter
{
    public const string CurrentSchemaVersion = "1.0";
    public const string ManifestFileName = "manifest.json";

    internal static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    private readonly string _rootDirectory;
    private readonly string _caseId;
    private readonly string _acquiredBy;
    private readonly DateTimeOffset _createdUtc;
    private readonly List<EvidenceArtifact> _artifacts = new();
    private readonly List<NotAcquiredArtifact> _notAcquired = new();
    private bool _finalized;

    public EvidenceBundleWriter(string rootDirectory, string caseId, string? acquiredBy = null)
    {
        if (string.IsNullOrWhiteSpace(rootDirectory))
            throw new ArgumentException("Root directory is required.", nameof(rootDirectory));
        if (string.IsNullOrWhiteSpace(caseId))
            throw new ArgumentException("Case ID is required.", nameof(caseId));

        _rootDirectory = Path.GetFullPath(rootDirectory);
        _caseId = caseId.Trim();
        _acquiredBy = string.IsNullOrWhiteSpace(acquiredBy) ? Environment.UserName : acquiredBy.Trim();
        _createdUtc = DateTimeOffset.UtcNow;

        Directory.CreateDirectory(_rootDirectory);
    }

    public EvidenceArtifact AddArtifact(
        string host,
        EvidenceArtifactKind kind,
        string fileName,
        Stream content,
        string? originalSourcePath = null)
    {
        ObjectDisposedException.ThrowIf(_finalized, this);
        ArgumentNullException.ThrowIfNull(content);

        var safeHost = SanitizeSegment(host, nameof(host));
        var safeFile = SanitizeSegment(fileName, nameof(fileName));

        var relativePath = Path.Combine("raw", safeHost, safeFile).Replace('\\', '/');
        var fullPath = Path.Combine(_rootDirectory, "raw", safeHost, safeFile);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);

        long sizeBytes = 0;
        string sha256Hex;
        using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
        using (var destination = new FileStream(fullPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            var buffer = new byte[81920];
            int read;
            while ((read = content.Read(buffer, 0, buffer.Length)) > 0)
            {
                hasher.AppendData(buffer, 0, read);
                destination.Write(buffer, 0, read);
                sizeBytes += read;
            }

            sha256Hex = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
        }

        var artifact = new EvidenceArtifact(
            safeHost,
            kind,
            relativePath,
            sizeBytes,
            sha256Hex,
            DateTimeOffset.UtcNow,
            originalSourcePath);
        _artifacts.Add(artifact);
        return artifact;
    }

    public void RecordNotAcquired(NotAcquiredArtifact artifact)
    {
        ObjectDisposedException.ThrowIf(_finalized, this);
        ArgumentNullException.ThrowIfNull(artifact);

        _notAcquired.Add(artifact);
    }

    public EvidenceManifest FinalizeManifest()
    {
        if (_finalized)
            throw new InvalidOperationException("Manifest has already been finalized.");

        // The list of what was not acquired is written even when it is empty: an empty list says that everything
        // that was asked for is in the bundle, and a manifest without the list says nothing.
        var manifest = new EvidenceManifest(
            CurrentSchemaVersion,
            _caseId,
            _createdUtc,
            _acquiredBy,
            _artifacts.ToList(),
            _notAcquired.ToList());

        var manifestPath = Path.Combine(_rootDirectory, ManifestFileName);
        var tempPath = manifestPath + ".tmp";
        var json = JsonSerializer.Serialize(manifest, JsonOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, manifestPath, overwrite: true);

        _finalized = true;
        return manifest;
    }

    public void Dispose()
    {
        if (!_finalized && (_artifacts.Count > 0 || _notAcquired.Count > 0))
        {
            FinalizeManifest();
        }
    }

    internal static string SanitizeSegment(string value, string paramName)
    {
        var trimmed = (value ?? string.Empty).Trim();
        if (trimmed.Length == 0 || trimmed is "." or "..")
            throw new ArgumentException($"Invalid path segment: {value}", paramName);

        foreach (var c in trimmed)
        {
            if (char.IsControl(c) || c is '/' or '\\' or ':' or '*' or '?' or '"' or '<' or '>' or '|')
                throw new ArgumentException($"Unsafe character in path segment: {value}", paramName);
        }

        return trimmed;
    }
}

/// <summary>Read-only reader for a finalized evidence bundle with built-in SHA-256 integrity verification.</summary>
public sealed class EvidenceBundleReader : IEvidenceBundleReader
{
    private readonly string _rootDirectory;

    public EvidenceBundleReader(string rootDirectory)
    {
        if (string.IsNullOrWhiteSpace(rootDirectory))
            throw new ArgumentException("Root directory is required.", nameof(rootDirectory));

        _rootDirectory = Path.GetFullPath(rootDirectory);
        var manifestPath = Path.Combine(_rootDirectory, EvidenceBundleWriter.ManifestFileName);
        if (!File.Exists(manifestPath))
            throw new FileNotFoundException("Evidence bundle manifest.json was not found.", manifestPath);

        var json = File.ReadAllText(manifestPath);
        var manifest = JsonSerializer.Deserialize<EvidenceManifest>(json, EvidenceBundleWriter.JsonOptions)
            ?? throw new FormatException("Evidence bundle manifest.json is empty or malformed.");
        Manifest = Printable(manifest);
    }

    public EvidenceManifest Manifest { get; }

    // manifest.json comes with the bundle, and a bundle can come from anybody. Its text is put on a screen, as the
    // host of an event and in the text of a finding, so it is made printable here, once. A path that this changes
    // names a file that is not there, which is a finding: it never opens a different file.
    private static EvidenceManifest Printable(EvidenceManifest manifest) => manifest with
    {
        SchemaVersion = Show(manifest.SchemaVersion),
        CaseId = Show(manifest.CaseId),
        AcquiredBy = Show(manifest.AcquiredBy),
        Artifacts = (manifest.Artifacts ?? Array.Empty<EvidenceArtifact>())
            .Select(artifact => artifact is null
                ? throw EmptyEntry("artifacts")
                : artifact with
                {
                    Host = Show(artifact.Host),
                    RelativePath = Show(artifact.RelativePath),
                    Sha256 = Show(artifact.Sha256),
                    OriginalSourcePath = artifact.OriginalSourcePath is null ? null : Show(artifact.OriginalSourcePath),
                })
            .ToList(),
        NotAcquired = manifest.NotAcquired?
            .Select(gap => gap is null
                ? throw EmptyEntry("notAcquired")
                : gap with
                {
                    Host = Show(gap.Host),
                    FileName = Show(gap.FileName),
                    Status = Show(gap.Status),
                    Message = gap.Message is null ? null : Show(gap.Message),
                })
            .ToList(),
    };

    private static FormatException EmptyEntry(string list) => new($"Evidence bundle manifest.json has an empty entry in '{list}'.");

    private static string Show(string? text) => SafeText.Printable(text, keepLineBreaks: false);

    public Stream OpenRead(EvidenceArtifact artifact)
    {
        ArgumentNullException.ThrowIfNull(artifact);
        var fullPath = ResolveArtifactPath(artifact);
        return new FileStream(fullPath, FileMode.Open, FileAccess.Read, FileShare.Read);
    }

    /// <summary>
    /// A finding for every computer from which something that was asked for could not be acquired. The bundle holds only
    /// what was acquired, so a computer whose Security log is missing says nothing about itself, and the case must not
    /// read as complete: it is the manifest that remembers, whenever the bundle is read.
    /// </summary>
    public IReadOnlyList<IntegrityFinding> AcquisitionGaps()
    {
        return (Manifest.NotAcquired ?? Array.Empty<NotAcquiredArtifact>())
            .GroupBy(gap => gap.Host, StringComparer.OrdinalIgnoreCase)
            .Select(host =>
            {
                var acquired = Manifest.Artifacts.Count(artifact => string.Equals(artifact.Host, host.Key, StringComparison.OrdinalIgnoreCase));
                var reasons = host
                    .GroupBy(gap => (gap.Status, gap.Message))
                    .Select(group => $"{string.Join(", ", group.Select(gap => gap.FileName))}: {group.Key.Status}"
                                     + (string.IsNullOrEmpty(group.Key.Message) ? string.Empty : $" ({group.Key.Message})"));

                return new IntegrityFinding(
                    IntegritySeverity.Warning,
                    IntegrityFindingKind.AcquisitionIncomplete,
                    host.Key,
                    "Acquisition",
                    null,
                    $"{host.Count()} of {acquired + host.Count()} artifact(s) of {host.Key} were not acquired. {string.Join("; ", reasons)}",
                    Array.Empty<long>());
            })
            .ToList();
    }

    public IReadOnlyList<IntegrityFinding> VerifyHashes()
    {
        var findings = new List<IntegrityFinding>();

        foreach (var artifact in Manifest.Artifacts)
        {
            string fullPath;
            try
            {
                fullPath = ResolveArtifactPath(artifact);
            }
            catch (Exception ex)
            {
                findings.Add(new IntegrityFinding(
                    IntegritySeverity.Critical,
                    IntegrityFindingKind.MissingArtifact,
                    artifact.Host,
                    artifact.Kind.ToString(),
                    artifact.AcquiredUtc,
                    $"Artifact path is invalid: {ex.Message}",
                    Array.Empty<long>()));
                continue;
            }

            if (!File.Exists(fullPath))
            {
                findings.Add(new IntegrityFinding(
                    IntegritySeverity.Critical,
                    IntegrityFindingKind.MissingArtifact,
                    artifact.Host,
                    artifact.Kind.ToString(),
                    artifact.AcquiredUtc,
                    $"Artifact file '{artifact.RelativePath}' is missing from the evidence bundle.",
                    Array.Empty<long>()));
                continue;
            }

            var actualHash = ComputeSha256(fullPath);
            if (!string.Equals(actualHash, artifact.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new IntegrityFinding(
                    IntegritySeverity.Critical,
                    IntegrityFindingKind.HashMismatch,
                    artifact.Host,
                    artifact.Kind.ToString(),
                    artifact.AcquiredUtc,
                    $"SHA-256 mismatch for '{artifact.RelativePath}': expected {artifact.Sha256}, actual {actualHash}.",
                    Array.Empty<long>()));
            }
        }

        return findings;
    }

    private string ResolveArtifactPath(EvidenceArtifact artifact)
    {
        var normalized = artifact.RelativePath.Replace('/', Path.DirectorySeparatorChar);
        var combined = Path.GetFullPath(Path.Combine(_rootDirectory, normalized));
        var rootWithSep = _rootDirectory.EndsWith(Path.DirectorySeparatorChar)
            ? _rootDirectory
            : _rootDirectory + Path.DirectorySeparatorChar;

        if (!combined.StartsWith(rootWithSep, StringComparison.Ordinal))
            throw new InvalidOperationException($"Artifact path escapes bundle root: {artifact.RelativePath}");

        return combined;
    }

    private static string ComputeSha256(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
