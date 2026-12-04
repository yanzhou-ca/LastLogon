using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Correlation;

/// <summary>
/// Pure-memory single-host session lifeline reconstructor. Correlates logon, RDP lifecycle
/// (1149 -> 4624 -> 21 -> 22 -> 24/4800 -> 23/4634), and system shutdown events (6006/6008)
/// by (Host, LogonId) and (Host, SessionId), optionally enriching account identities from
/// offline ProfileList registry records.
/// </summary>
public static class SessionReconstructor
{
    public static IReadOnlyList<ReconstructedSession> Reconstruct(
        IEnumerable<ForensicTimelineEntry> entries,
        IEnumerable<ProfileRegistryRecord>? profileRecords = null)
    {
        ArgumentNullException.ThrowIfNull(entries);

        var profileLookup = BuildProfileLookup(profileRecords);
        var sessions = new List<ReconstructedSession>();

        foreach (var hostGroup in entries.GroupBy(e => e.Host, StringComparer.OrdinalIgnoreCase))
        {
            var host = hostGroup.Key;
            var ordered = hostGroup.OrderBy(e => e.TimeUtc).ThenBy(e => e.EventRecordId ?? 0).ToList();
            var openSessions = new List<MutableSession>();

            foreach (var entry in ordered)
            {
                if (entry.Category is ForensicEventCategory.SystemShutdown or ForensicEventCategory.UnexpectedShutdown)
                {
                    var reason = entry.Category == ForensicEventCategory.UnexpectedShutdown
                        ? "Unexpected shutdown (Event 6008)"
                        : "System shutdown (Event 6006)";
                    foreach (var active in openSessions)
                    {
                        active.EndUtc = entry.TimeUtc;
                        active.EndReason = reason;
                        active.Events.Add(entry);
                        sessions.Add(active.ToImmutable());
                    }
                    openSessions.Clear();
                    continue;
                }

                if (entry.Category == ForensicEventCategory.RdpNetworkArrival)
                {
                    // Event 1149 is network arrival only; never starts a session on its own,
                    // but can attach to a matching open session if already present.
                    continue;
                }

                if (IsSessionStart(entry))
                {
                    var existing = FindMatchingOpen(openSessions, entry);
                    if (existing is not null)
                    {
                        existing.Merge(entry, profileLookup);
                    }
                    else
                    {
                        var created = new MutableSession(host, entry, profileLookup);
                        openSessions.Add(created);
                    }
                    continue;
                }

                if (IsSessionLifecycle(entry))
                {
                    var existing = FindMatchingOpen(openSessions, entry);
                    if (existing is not null)
                    {
                        existing.Merge(entry, profileLookup);
                    }
                    continue;
                }

                if (IsSessionEnd(entry))
                {
                    var existing = FindMatchingOpen(openSessions, entry);
                    if (existing is not null)
                    {
                        existing.Merge(entry, profileLookup);
                        existing.EndUtc = entry.TimeUtc;
                        existing.EndReason = entry.Category == ForensicEventCategory.RdpSessionLogoff
                            ? "RDP session logoff (Event 23)"
                            : $"Logoff (Event {entry.EventId})";
                        sessions.Add(existing.ToImmutable());
                        openSessions.Remove(existing);
                    }
                }
            }

            foreach (var stillOpen in openSessions)
            {
                sessions.Add(stillOpen.ToImmutable());
            }
        }

        return sessions
            .OrderByDescending(s => s.StartUtc)
            .ToList();
    }

    private static bool IsSessionStart(ForensicTimelineEntry e)
        => e.Category switch
        {
            ForensicEventCategory.LogonSuccess => e.LogonType is null or 2 or 7 or 10 or 11 or 12 or 13,
            ForensicEventCategory.RdpSessionLogon => true,
            _ => false
        };

    private static bool IsSessionLifecycle(ForensicTimelineEntry e)
        => e.Category is ForensicEventCategory.RdpShellStart
            or ForensicEventCategory.RdpSessionDisconnect
            or ForensicEventCategory.RdpSessionReconnect
            or ForensicEventCategory.SessionLock
            or ForensicEventCategory.SessionUnlock
            or ForensicEventCategory.ProfileLoad
            or ForensicEventCategory.SpecialPrivilegeLogon;

    private static bool IsSessionEnd(ForensicTimelineEntry e)
        => e.Category is ForensicEventCategory.Logoff
            or ForensicEventCategory.RdpSessionLogoff
            or ForensicEventCategory.ProfileUnload;

    private static MutableSession? FindMatchingOpen(List<MutableSession> openSessions, ForensicTimelineEntry entry)
    {
        // 1. Exact LogonId match
        if (!string.IsNullOrEmpty(entry.LogonId))
        {
            var byLogon = openSessions.LastOrDefault(s =>
                string.Equals(s.LogonId, entry.LogonId, StringComparison.OrdinalIgnoreCase));
            if (byLogon is not null) return byLogon;
        }

        // 2. Exact SessionId match (links Security 4624 + LSM 21/22/23/24 + Winlogon 7001/7002)
        if (!string.IsNullOrEmpty(entry.SessionId))
        {
            var bySession = openSessions.LastOrDefault(s =>
                string.Equals(s.SessionId, entry.SessionId, StringComparison.OrdinalIgnoreCase));
            if (bySession is not null) return bySession;
        }

        // 3. Same AccountSid or AccountName within a tight correlation window (e.g., 4624 + LSM 21 within 2 minutes)
        if (!string.IsNullOrEmpty(entry.AccountSid))
        {
            var bySid = openSessions.LastOrDefault(s =>
                string.Equals(s.AccountSid, entry.AccountSid, StringComparison.OrdinalIgnoreCase)
                && (entry.TimeUtc - s.StartUtc).Duration() <= TimeSpan.FromMinutes(2));
            if (bySid is not null) return bySid;
        }

        if (!string.IsNullOrEmpty(entry.AccountName))
        {
            var byName = openSessions.LastOrDefault(s =>
                string.Equals(s.AccountName, entry.AccountName, StringComparison.OrdinalIgnoreCase)
                && (entry.TimeUtc - s.StartUtc).Duration() <= TimeSpan.FromMinutes(2));
            if (byName is not null) return byName;
        }

        return null;
    }

    private static Dictionary<(string Host, string Sid), ProfileRegistryRecord> BuildProfileLookup(
        IEnumerable<ProfileRegistryRecord>? records)
    {
        var map = new Dictionary<(string Host, string Sid), ProfileRegistryRecord>(new HostSidComparer());
        if (records is null) return map;

        foreach (var r in records)
        {
            map[(r.Host, r.Sid)] = r;
        }
        return map;
    }

    private sealed class MutableSession
    {
        public string Host { get; }
        public string? AccountSid { get; private set; }
        public string? AccountName { get; private set; }
        public string? AccountDomain { get; private set; }
        public string? SessionId { get; private set; }
        public string? LogonId { get; private set; }
        public DateTimeOffset StartUtc { get; }
        public DateTimeOffset? EndUtc { get; set; }
        public string? EndReason { get; set; }
        public string? SourceIp { get; private set; }
        public bool IsRdp { get; private set; }
        public List<ForensicTimelineEntry> Events { get; } = new();

        public MutableSession(
            string host,
            ForensicTimelineEntry first,
            Dictionary<(string Host, string Sid), ProfileRegistryRecord> profiles)
        {
            Host = host;
            StartUtc = first.TimeUtc;
            Merge(first, profiles);
        }

        public void Merge(
            ForensicTimelineEntry e,
            Dictionary<(string Host, string Sid), ProfileRegistryRecord> profiles)
        {
            Events.Add(e);
            AccountSid ??= e.AccountSid;
            AccountName ??= e.AccountName;
            AccountDomain ??= e.AccountDomain;
            SessionId ??= e.SessionId;
            LogonId ??= e.LogonId;
            SourceIp ??= e.SourceIp;

            if (e.Category is ForensicEventCategory.RdpSessionLogon
                or ForensicEventCategory.RdpShellStart
                or ForensicEventCategory.RdpSessionDisconnect
                or ForensicEventCategory.RdpSessionReconnect
                or ForensicEventCategory.RdpSessionLogoff
                || e.LogonType == 10
                || (e.LogonType == 7 && !string.IsNullOrEmpty(e.SourceIp)))
            {
                IsRdp = true;
            }

            // Enrich missing account name from offline ProfileList if available (cross-platform separator handling)
            if (AccountName is null && AccountSid is not null && profiles.TryGetValue((Host, AccountSid), out var profile))
            {
                var trimmed = profile.ProfileImagePath.TrimEnd('\\', '/');
                var sep = trimmed.LastIndexOfAny(new[] { '\\', '/' });
                AccountName = sep >= 0 ? trimmed[(sep + 1)..] : trimmed;
            }
        }

        public ReconstructedSession ToImmutable() => new(
            Host,
            AccountSid,
            AccountName,
            AccountDomain,
            SessionId,
            LogonId,
            StartUtc,
            EndUtc,
            EndReason,
            SourceIp,
            IsRdp,
            Events.ToList());
    }

    private sealed class HostSidComparer : IEqualityComparer<(string Host, string Sid)>
    {
        public bool Equals((string Host, string Sid) x, (string Host, string Sid) y)
            => string.Equals(x.Host, y.Host, StringComparison.OrdinalIgnoreCase)
               && string.Equals(x.Sid, y.Sid, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Host, string Sid) obj)
            => HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Host),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Sid));
    }
}
