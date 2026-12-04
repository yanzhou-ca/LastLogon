using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Correlation;

/// <summary>
/// Lightweight in-memory cross-host lateral movement &amp; brute-force analyzer (inspired by LogonTracer's
/// host/IP-to-account graph model, without requiring an external graph database).
/// </summary>
public static class LateralMovementAnalyzer
{
    public static IReadOnlyList<LateralMovementEdge> BuildMovementGraph(
        IEnumerable<ForensicTimelineEntry> entries,
        string? filterAccountOrSid = null,
        string? filterSourceIp = null)
    {
        ArgumentNullException.ThrowIfNull(entries);

        var relevant = entries.Where(e =>
            e.Category is ForensicEventCategory.LogonSuccess
                or ForensicEventCategory.ExplicitCredentials
                or ForensicEventCategory.RdpSessionLogon
                or ForensicEventCategory.RdpSessionReconnect
                or ForensicEventCategory.RdpNetworkArrival);

        if (!string.IsNullOrWhiteSpace(filterAccountOrSid))
        {
            var needle = filterAccountOrSid.Trim();
            relevant = relevant.Where(e =>
                string.Equals(e.AccountSid, needle, StringComparison.OrdinalIgnoreCase)
                || string.Equals(e.AccountName, needle, StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(filterSourceIp))
        {
            var ip = filterSourceIp.Trim();
            relevant = relevant.Where(e => string.Equals(e.SourceIp, ip, StringComparison.OrdinalIgnoreCase));
        }

        var edges = relevant
            .GroupBy(e => (
                AccountKey: e.AccountSid ?? e.AccountName ?? "",
                SourceIp: e.SourceIp ?? "",
                DestinationHost: e.Host),
                new EdgeKeyComparer())
            .Select(g =>
            {
                var items = g.OrderBy(x => x.TimeUtc).ToList();
                var first = items[0];
                var last = items[^1];
                return new LateralMovementEdge(
                    items.Select(x => x.AccountSid).FirstOrDefault(s => !string.IsNullOrEmpty(s)),
                    items.Select(x => x.AccountName).FirstOrDefault(n => !string.IsNullOrEmpty(n)),
                    string.IsNullOrEmpty(g.Key.SourceIp) ? null : g.Key.SourceIp,
                    g.Key.DestinationHost,
                    first.TimeUtc,
                    last.TimeUtc,
                    items.Count,
                    items.Select(x => x.Category).Distinct().ToList());
            })
            .OrderBy(edge => edge.FirstSeenUtc)
            .ToList();

        return edges;
    }

    /// <summary>Clusters failed logons (Event 4625) within a sliding window to detect brute-force or password spray bursts.</summary>
    public static IReadOnlyList<FailedLogonBurst> DetectFailedLogonBursts(
        IEnumerable<ForensicTimelineEntry> entries,
        int minFailures = 5,
        TimeSpan? window = null)
    {
        ArgumentNullException.ThrowIfNull(entries);
        var windowSpan = window ?? TimeSpan.FromMinutes(10);
        var bursts = new List<FailedLogonBurst>();

        var failedGroups = entries
            .Where(e => e.Category == ForensicEventCategory.LogonFailed)
            .GroupBy(e => (Host: e.Host, SourceIp: e.SourceIp ?? ""), new HostIpComparer());

        foreach (var group in failedGroups)
        {
            var ordered = group.OrderBy(e => e.TimeUtc).ToList();
            var i = 0;
            while (i < ordered.Count)
            {
                var start = ordered[i].TimeUtc;
                var j = i;
                while (j < ordered.Count && ordered[j].TimeUtc - start <= windowSpan)
                {
                    j++;
                }

                var count = j - i;
                if (count >= minFailures)
                {
                    var slice = ordered.GetRange(i, count);
                    var accounts = slice
                        .Select(e => e.AccountName ?? e.AccountSid ?? "unknown")
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .OrderBy(a => a, StringComparer.OrdinalIgnoreCase)
                        .ToList();

                    bursts.Add(new FailedLogonBurst(
                        group.Key.Host,
                        string.IsNullOrEmpty(group.Key.SourceIp) ? null : group.Key.SourceIp,
                        slice[0].TimeUtc,
                        slice[^1].TimeUtc,
                        count,
                        accounts));

                    i = j;
                }
                else
                {
                    i++;
                }
            }
        }

        return bursts.OrderByDescending(b => b.FailureCount).ToList();
    }

    private sealed class EdgeKeyComparer : IEqualityComparer<(string AccountKey, string SourceIp, string DestinationHost)>
    {
        public bool Equals((string AccountKey, string SourceIp, string DestinationHost) x, (string AccountKey, string SourceIp, string DestinationHost) y)
            => string.Equals(x.AccountKey, y.AccountKey, StringComparison.OrdinalIgnoreCase)
               && string.Equals(x.SourceIp, y.SourceIp, StringComparison.OrdinalIgnoreCase)
               && string.Equals(x.DestinationHost, y.DestinationHost, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string AccountKey, string SourceIp, string DestinationHost) obj)
            => HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.AccountKey),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.SourceIp),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.DestinationHost));
    }

    private sealed class HostIpComparer : IEqualityComparer<(string Host, string SourceIp)>
    {
        public bool Equals((string Host, string SourceIp) x, (string Host, string SourceIp) y)
            => string.Equals(x.Host, y.Host, StringComparison.OrdinalIgnoreCase)
               && string.Equals(x.SourceIp, y.SourceIp, StringComparison.OrdinalIgnoreCase);

        public int GetHashCode((string Host, string SourceIp) obj)
            => HashCode.Combine(
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.Host),
                StringComparer.OrdinalIgnoreCase.GetHashCode(obj.SourceIp));
    }
}
