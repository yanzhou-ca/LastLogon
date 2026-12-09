namespace LastLogon.Forensics.Abstractions;

/// <summary>Type of raw forensic artifact stored inside an evidence bundle.</summary>
public enum EvidenceArtifactKind
{
    EvtxSecurity,
    EvtxSystem,
    EvtxUserProfileService,
    EvtxRdpLocalSessionManager,
    EvtxRdpRemoteConnectionManager,
    EvtxOther,
    RegistrySoftwareHive,
    XmlEventExport
}

/// <summary>Normalized forensic category for logon, session, lateral movement, and anti-forensics events.</summary>
public enum ForensicEventCategory
{
    LogonSuccess,
    LogonFailed,
    Logoff,
    ExplicitCredentials,
    SpecialPrivilegeLogon,
    SessionLock,
    SessionUnlock,
    RdpNetworkArrival,
    RdpSessionLogon,
    RdpShellStart,
    RdpSessionDisconnect,
    RdpSessionReconnect,
    RdpSessionLogoff,
    ProfileLoad,
    ProfileUnload,
    SystemBoot,
    SystemShutdown,
    UnexpectedShutdown,
    LogCleared,
    Unknown
}

/// <summary>Severity of an evidence integrity or anti-forensics finding.</summary>
public enum IntegritySeverity
{
    Info,
    Warning,
    Critical
}

/// <summary>Kind of evidence integrity anomaly detected across artifacts.</summary>
public enum IntegrityFindingKind
{
    HashMismatch,
    MissingArtifact,
    AuditLogCleared,
    SystemLogCleared,
    RecordIdGap,
    SilentTimeGap,
    ClockRollback,
    ParseIncomplete,
    AcquisitionIncomplete
}

/// <summary>Immutable descriptor for a single raw artifact file captured in an evidence bundle.</summary>
public sealed record EvidenceArtifact(
    string Host,
    EvidenceArtifactKind Kind,
    string RelativePath,
    long SizeBytes,
    string Sha256,
    DateTimeOffset AcquiredUtc,
    string? OriginalSourcePath = null);

/// <summary>
/// An artifact that was asked for and could not be acquired: the Security log that was locked, a computer that was
/// offline. The bundle holds only what was acquired, so what is missing is recorded in the manifest, where whoever
/// reads the bundle again can see it.
/// </summary>
public sealed record NotAcquiredArtifact(
    string Host,
    EvidenceArtifactKind Kind,
    string FileName,
    string Status,
    string? Message);

/// <summary>
/// Manifest stored at the root of an evidence bundle (manifest.json) for chain-of-custody verification.
/// <see cref="NotAcquired"/> is empty when everything that was asked for was acquired, and null in a manifest that was
/// written before the list existed, which says nothing either way.
/// </summary>
public sealed record EvidenceManifest(
    string SchemaVersion,
    string CaseId,
    DateTimeOffset CreatedUtc,
    string AcquiredBy,
    IReadOnlyList<EvidenceArtifact> Artifacts,
    IReadOnlyList<NotAcquiredArtifact>? NotAcquired = null);

/// <summary>Normalized timeline entry produced from any supported forensic event log source.</summary>
public sealed record ForensicTimelineEntry(
    DateTimeOffset TimeUtc,
    string Host,
    string Channel,
    int EventId,
    long? EventRecordId,
    ForensicEventCategory Category,
    string? AccountSid,
    string? AccountName,
    string? AccountDomain,
    string? SessionId,
    string? LogonId,
    int? LogonType,
    string? SourceIp,
    string? WorkstationName,
    string? TargetServerName,
    string? ArtifactSha256,
    IReadOnlyDictionary<string, string> RawFields);

/// <summary>Authoritative user profile record extracted from an offline SOFTWARE Registry hive.</summary>
public sealed record ProfileRegistryRecord(
    string Host,
    string Sid,
    string ProfileImagePath,
    DateTimeOffset? LoadTimeUtc,
    DateTimeOffset? UnloadTimeUtc,
    bool IsDeleted = false);

/// <summary>Single integrity or tampering alert surfaced by the Integrity module.</summary>
public sealed record IntegrityFinding(
    IntegritySeverity Severity,
    IntegrityFindingKind Kind,
    string Host,
    string Channel,
    DateTimeOffset? TimeUtc,
    string Details,
    IReadOnlyList<long> RelatedRecordIds);

/// <summary>Reconstructed user session lifeline on a single host.</summary>
public sealed record ReconstructedSession(
    string Host,
    string? AccountSid,
    string? AccountName,
    string? AccountDomain,
    string? SessionId,
    string? LogonId,
    DateTimeOffset StartUtc,
    DateTimeOffset? EndUtc,
    string? EndReason,
    string? SourceIp,
    bool IsRdp,
    IReadOnlyList<ForensicTimelineEntry> Events);

/// <summary>Cross-host lateral movement edge linking an account/source IP to a destination host.</summary>
public sealed record LateralMovementEdge(
    string? AccountSid,
    string? AccountName,
    string? SourceIp,
    string DestinationHost,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    int EventCount,
    IReadOnlyList<ForensicEventCategory> Categories);

/// <summary>Detected cluster of failed logons indicating potential brute-force or password spraying.</summary>
public sealed record FailedLogonBurst(
    string Host,
    string? SourceIp,
    DateTimeOffset WindowStartUtc,
    DateTimeOffset WindowEndUtc,
    int FailureCount,
    IReadOnlyList<string> TargetedAccounts);

/// <summary>Raw event record yielded by any pluggable EVTX reader before DFIR normalization.</summary>
public sealed record RawEventXml(
    string Host,
    string ChannelHint,
    string Xml,
    string? ArtifactSha256);

/// <summary>Pluggable reader boundary for extracting event XML from offline EVTX or XML files.</summary>
public interface IEvtxRecordReader
{
    IEnumerable<RawEventXml> ReadEvents(
        Stream stream,
        string host,
        string channelHint,
        string? artifactSha256,
        Action<string>? onParseError = null);
}

/// <summary>Read-only access to an evidence bundle and its SHA-256 integrity verification.</summary>
public interface IEvidenceBundleReader
{
    EvidenceManifest Manifest { get; }

    Stream OpenRead(EvidenceArtifact artifact);

    IReadOnlyList<IntegrityFinding> VerifyHashes();

    /// <summary>A finding for every computer from which something that was asked for could not be acquired.</summary>
    IReadOnlyList<IntegrityFinding> AcquisitionGaps();
}

/// <summary>Write-once builder for creating a hashed, chain-of-custody evidence bundle.</summary>
public interface IEvidenceBundleWriter : IDisposable
{
    EvidenceArtifact AddArtifact(
        string host,
        EvidenceArtifactKind kind,
        string fileName,
        Stream content,
        string? originalSourcePath = null);

    /// <summary>Records in the manifest an artifact that was asked for and could not be acquired.</summary>
    void RecordNotAcquired(NotAcquiredArtifact artifact);

    EvidenceManifest FinalizeManifest();
}
