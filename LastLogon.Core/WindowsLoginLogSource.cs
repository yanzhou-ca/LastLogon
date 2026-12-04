using System.Diagnostics.Eventing.Reader;

namespace LastLogon.Core;

/// <summary>
/// Reads the login and logout records from the System log and the User Profile Service log of a computer, over
/// the same event-log connection that Logon history uses.
/// </summary>
public sealed class WindowsLoginLogSource : ILoginLogSource
{
    private readonly Func<string, EventLogSession> _openSession;
    private readonly AsyncLocal<ScopedSession?> _activeScope = new();

    // The host is addressed the way the SMB scan addresses it, so that a short name cannot be resolved to a
    // different machine by short-name resolution.
    public WindowsLoginLogSource()
        : this(computer => new EventLogSession(ComputerTarget.Qualify(computer)))
    {
    }

    /// <summary>For tests: a session factory that reads the logs of this computer.</summary>
    internal WindowsLoginLogSource(Func<string, EventLogSession> openSession)
    {
        _openSession = openSession ?? throw new ArgumentNullException(nameof(openSession));
    }

    /// <summary>
    /// Keeps one <see cref="EventLogSession"/> open for the duration of a single log read so
    /// <see cref="ReadRecordXml"/>, <see cref="ReadOldestRecordTime"/>, and the presence probe share
    /// the same RPC connection instead of reconnecting up to three times per log.
    /// </summary>
    public IDisposable OpenSessionScope(string computer)
    {
        var previous = _activeScope.Value;
        var scope = new ScopedSession(computer, _openSession, previous, restored => _activeScope.Value = restored);
        _activeScope.Value = scope;
        return scope;
    }

    public static string LogName(LoginLog log) => log switch
    {
        LoginLog.System => "System",
        LoginLog.UserProfileService => "Microsoft-Windows-User Profile Service/Operational",
        _ => throw new ArgumentOutOfRangeException(nameof(log))
    };

    /// <summary>
    /// The filter for the login and logout records of a log, for one user when <paramref name="sid"/> is given.
    /// The SID goes into the query, so it must parse as a SID: anything else is refused with an
    /// <see cref="ArgumentException"/>.
    /// </summary>
    public static string BuildRecordXPath(LoginLog log, string? sid)
    {
        var user = string.Empty;
        if (sid is not null)
        {
            if (!SidText.TryNormalize(sid, out user))
            {
                throw new ArgumentException("The text is not a SID.", nameof(sid));
            }
        }

        var forOneUser = sid is not null;
        return log switch
        {
            LoginLog.System => forOneUser
                ? $"*[System[Provider[@Name='{LoginRecordParser.WinlogonProvider}'] and (EventID=7001 or EventID=7002)] and EventData[Data[@Name='UserSid']='{user}']]"
                : $"*[System[Provider[@Name='{LoginRecordParser.WinlogonProvider}'] and (EventID=7001 or EventID=7002)]]",
            LoginLog.UserProfileService => forOneUser
                ? $"*[System[(EventID=1 or EventID=3) and Security[@UserID='{user}']]]"
                : "*[System[(EventID=1 or EventID=3)]]",
            _ => throw new ArgumentOutOfRangeException(nameof(log))
        };
    }

    public IEnumerable<string> ReadRecordXml(string computer, LoginLog log, string? sid, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var xpath = BuildRecordXPath(log, sid);
        var (session, ownsSession) = AcquireSession(computer);
        try
        {
            var query = new EventLogQuery(LogName(log), PathType.LogName, xpath)
            {
                Session = session,
                ReverseDirection = true
            };
            using var reader = new EventLogReader(query);
            using var cancellationRegistration = cancellationToken.Register(reader.CancelReading);

            EventRecord? record;
            while ((record = reader.ReadEvent()) is not null)
            {
                using (record)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    yield return record.ToXml();
                }
            }
        }
        finally
        {
            if (ownsSession) session.Dispose();
        }
    }

    public DateTimeOffset? ReadOldestRecordTime(string computer, LoginLog log, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var (session, ownsSession) = AcquireSession(computer);
        try
        {
            var query = new EventLogQuery(LogName(log), PathType.LogName, "*")
            {
                Session = session,
                ReverseDirection = false
            };
            using var reader = new EventLogReader(query);
            using var cancellationRegistration = cancellationToken.Register(reader.CancelReading);

            using var record = reader.ReadEvent();
            return record?.TimeCreated is { } created ? new DateTimeOffset(created.ToUniversalTime()) : null;
        }
        finally
        {
            if (ownsSession) session.Dispose();
        }
    }

    private (EventLogSession Session, bool OwnsSession) AcquireSession(string computer)
    {
        var scope = _activeScope.Value;
        if (scope is not null && scope.Matches(computer))
        {
            return (scope.GetOrOpen(), false);
        }

        return (_openSession(computer), true);
    }

    private sealed class ScopedSession : IDisposable
    {
        private readonly string _computer;
        private readonly Func<string, EventLogSession> _factory;
        private readonly ScopedSession? _previous;
        private readonly Action<ScopedSession?> _restore;
        private EventLogSession? _session;

        public ScopedSession(
            string computer,
            Func<string, EventLogSession> factory,
            ScopedSession? previous,
            Action<ScopedSession?> restore)
        {
            _computer = computer;
            _factory = factory;
            _previous = previous;
            _restore = restore;
        }

        public bool Matches(string computer)
            => string.Equals(_computer, computer, StringComparison.OrdinalIgnoreCase);

        public EventLogSession GetOrOpen() => _session ??= _factory(_computer);

        public void Dispose()
        {
            _restore(_previous);
            _session?.Dispose();
            _session = null;
        }
    }
}
