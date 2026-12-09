using LastLogon.Core;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Acquisition;

/// <summary>Outcome of attempting to acquire one forensic artifact from a target host.</summary>
public enum ArtifactAcquireStatus
{
    Acquired,
    HostOffline,
    AccessDenied,
    NotFound,
    LockedOrInUse,
    Error
}

/// <summary>Target specification for one remote forensic artifact.</summary>
public sealed record ArtifactTarget(
    EvidenceArtifactKind Kind,
    string OutputFileName,
    string RelativeAdminSharePath);

/// <summary>Result of acquiring a single artifact from a single host.</summary>
public sealed record ArtifactAcquireResult(
    string Host,
    EvidenceArtifactKind Kind,
    string OutputFileName,
    ArtifactAcquireStatus Status,
    EvidenceArtifact? Artifact,
    string? Message);

/// <summary>
/// Testable boundary for probing and reading raw read-only artifact files from a remote host.
/// Implementations must never modify target files or probe NTUSER.DAT sharing locks.
/// </summary>
public interface IRemoteArtifactSource
{
    Task<bool> IsSmbReachableAsync(string host, TimeSpan timeout, CancellationToken cancellationToken);

    Task<Stream> OpenReadOnlyAsync(string host, string relativeAdminSharePath, CancellationToken cancellationToken);

    /// <summary>
    /// The path that is recorded as the origin of an artifact. It names the host the way it was
    /// connected to, which is not always the way it was typed.
    /// </summary>
    string DescribeSource(string host, string relativeAdminSharePath);
}

/// <summary>
/// Standard Windows SMB read-only artifact source with a fast, genuinely cancellable TCP 445
/// pre-check (1.5s default) so offline hosts never pin concurrency slots. Every host name goes
/// through <see cref="ComputerTarget"/>, like every other connection of the application: a name
/// that is not a host name, or a short name that cannot be completed with the DNS domain, is
/// refused before anything is connected to.
/// </summary>
public sealed class SmbRemoteArtifactSource : IRemoteArtifactSource
{
    public const int SmbPort = TcpPortProbe.SmbPort;

    public async Task<bool> IsSmbReachableAsync(string host, TimeSpan timeout, CancellationToken cancellationToken)
        => await TcpPortProbe.ProbeAsync(host, SmbPort, timeout, cancellationToken).ConfigureAwait(false)
           == PortProbeOutcome.Open;

    public Task<Stream> OpenReadOnlyAsync(string host, string relativeAdminSharePath, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        Stream stream = new FileStream(
            DescribeSource(host, relativeAdminSharePath),
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 81920,
            useAsync: true);
        return Task.FromResult(stream);
    }

    public string DescribeSource(string host, string relativeAdminSharePath)
        => ComputerTarget.UncPath(host, relativeAdminSharePath.TrimStart('\\', '/'));
}

/// <summary>
/// Bounded-concurrency forensic artifact acquirer. Short-circuits offline hosts in ~1.5s,
/// copies raw .evtx logs read-only into an <see cref="IEvidenceBundleWriter"/> (streaming SHA-256),
/// and never touches NTUSER.DAT.
/// </summary>
public sealed class ForensicAcquirer
{
    private const int SharingViolationHResultLow = 32;

    /// <summary>Default read-only DFIR logon &amp; RDP event log targets under C$\Windows\System32\winevt\Logs.</summary>
    public static readonly IReadOnlyList<ArtifactTarget> DefaultLogonTargets = new[]
    {
        new ArtifactTarget(EvidenceArtifactKind.EvtxSecurity, "Security.evtx", @"Windows\System32\winevt\Logs\Security.evtx"),
        new ArtifactTarget(EvidenceArtifactKind.EvtxSystem, "System.evtx", @"Windows\System32\winevt\Logs\System.evtx"),
        new ArtifactTarget(EvidenceArtifactKind.EvtxUserProfileService, "UserProfileService-Operational.evtx", @"Windows\System32\winevt\Logs\Microsoft-Windows-User Profile Service%4Operational.evtx"),
        new ArtifactTarget(EvidenceArtifactKind.EvtxRdpLocalSessionManager, "RDP-LocalSessionManager-Operational.evtx", @"Windows\System32\winevt\Logs\Microsoft-Windows-TerminalServices-LocalSessionManager%4Operational.evtx"),
        new ArtifactTarget(EvidenceArtifactKind.EvtxRdpRemoteConnectionManager, "RDP-RemoteConnectionManager-Operational.evtx", @"Windows\System32\winevt\Logs\Microsoft-Windows-TerminalServices-RemoteConnectionManager%4Operational.evtx")
    };

    private readonly IRemoteArtifactSource _source;
    private readonly int _maxParallelHosts;
    private readonly TimeSpan _probeTimeout;

    public ForensicAcquirer(
        IRemoteArtifactSource source,
        int maxParallelHosts = 4,
        TimeSpan? probeTimeout = null)
    {
        _source = source ?? throw new ArgumentNullException(nameof(source));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxParallelHosts);
        _maxParallelHosts = maxParallelHosts;
        _probeTimeout = probeTimeout ?? TimeSpan.FromMilliseconds(1500);
    }

    public async Task<IReadOnlyList<ArtifactAcquireResult>> AcquireAsync(
        IEnumerable<string> hosts,
        IEvidenceBundleWriter bundleWriter,
        CancellationToken cancellationToken,
        IReadOnlyList<ArtifactTarget>? targets = null)
    {
        ArgumentNullException.ThrowIfNull(hosts);
        ArgumentNullException.ThrowIfNull(bundleWriter);

        var targetList = targets ?? DefaultLogonTargets;
        var hostList = hosts
            .Select(h => (h ?? string.Empty).Trim())
            .Where(h => h.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var results = new List<ArtifactAcquireResult>();
        var resultsLock = new object();
        var writerLock = new object();
        using var gate = new SemaphoreSlim(_maxParallelHosts, _maxParallelHosts);

        var tasks = hostList.Select(async host =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var hostResults = await AcquireHostAsync(host, targetList, bundleWriter, writerLock, cancellationToken)
                    .ConfigureAwait(false);
                lock (resultsLock)
                {
                    results.AddRange(hostResults);
                }
            }
            finally
            {
                gate.Release();
            }
        }).ToArray();

        await Task.WhenAll(tasks).ConfigureAwait(false);
        return results;
    }

    private async Task<List<ArtifactAcquireResult>> AcquireHostAsync(
        string host,
        IReadOnlyList<ArtifactTarget> targets,
        IEvidenceBundleWriter bundleWriter,
        object writerLock,
        CancellationToken cancellationToken)
    {
        var list = new List<ArtifactAcquireResult>();

        bool reachable;
        try
        {
            reachable = await _source.IsSmbReachableAsync(host, _probeTimeout, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is InvalidOperationException or ArgumentException)
        {
            // The name cannot be addressed, for example because no DNS domain is known. Nothing was
            // connected to, and the reason is what this host shows; the other hosts go on as usual.
            foreach (var t in targets)
            {
                list.Add(new ArtifactAcquireResult(
                    host, t.Kind, t.OutputFileName, ArtifactAcquireStatus.Error, null, ex.Message));
            }
            return list;
        }

        if (!reachable)
        {
            foreach (var t in targets)
            {
                list.Add(new ArtifactAcquireResult(
                    host,
                    t.Kind,
                    t.OutputFileName,
                    ArtifactAcquireStatus.HostOffline,
                    null,
                    "Host unreachable on SMB port 445."));
            }
            return list;
        }

        foreach (var target in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                await using var remoteStream = await _source
                    .OpenReadOnlyAsync(host, target.RelativeAdminSharePath, cancellationToken)
                    .ConfigureAwait(false);

                var origin = _source.DescribeSource(host, target.RelativeAdminSharePath);
                EvidenceArtifact artifact;
                lock (writerLock)
                {
                    artifact = bundleWriter.AddArtifact(
                        host,
                        target.Kind,
                        target.OutputFileName,
                        remoteStream,
                        origin);
                }

                list.Add(new ArtifactAcquireResult(
                    host, target.Kind, target.OutputFileName, ArtifactAcquireStatus.Acquired, artifact, null));
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (UnauthorizedAccessException ex)
            {
                list.Add(new ArtifactAcquireResult(
                    host, target.Kind, target.OutputFileName, ArtifactAcquireStatus.AccessDenied, null, ex.Message));
            }
            catch (FileNotFoundException ex)
            {
                list.Add(new ArtifactAcquireResult(
                    host, target.Kind, target.OutputFileName, ArtifactAcquireStatus.NotFound, null, ex.Message));
            }
            catch (DirectoryNotFoundException ex)
            {
                list.Add(new ArtifactAcquireResult(
                    host, target.Kind, target.OutputFileName, ArtifactAcquireStatus.NotFound, null, ex.Message));
            }
            catch (IOException ex) when ((ex.HResult & 0xFFFF) == SharingViolationHResultLow)
            {
                list.Add(new ArtifactAcquireResult(
                    host, target.Kind, target.OutputFileName, ArtifactAcquireStatus.LockedOrInUse, null, ex.Message));
            }
            catch (Exception ex)
            {
                list.Add(new ArtifactAcquireResult(
                    host, target.Kind, target.OutputFileName, ArtifactAcquireStatus.Error, null, ex.Message));
            }
        }

        return list;
    }
}
