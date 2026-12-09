using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Evtx;

/// <summary>
/// Normalizes raw Windows Event XML across Security, System, User Profile Service,
/// TerminalServices-LocalSessionManager, and TerminalServices-RemoteConnectionManager
/// into uniform <see cref="ForensicTimelineEntry"/> records.
/// </summary>
public static class ForensicEventNormalizer
{
    private static readonly XNamespace EventNs = "http://schemas.microsoft.com/win/2004/08/events/event";

    public const string SecurityChannel = "Security";
    public const string SystemChannel = "System";
    public const string UserProfileServiceChannel = "Microsoft-Windows-User Profile Service/Operational";
    public const string RdpLocalSessionManagerChannel = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational";
    public const string RdpRemoteConnectionManagerChannel = "Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational";

    public static ForensicTimelineEntry? TryNormalize(RawEventXml raw, Action<string>? onError = null)
    {
        try
        {
            return Normalize(raw);
        }
        catch (Exception ex) when (ex is FormatException or XmlException)
        {
            onError?.Invoke($"Skipped malformed event on {raw.Host}: {ex.Message}");
            return null;
        }
    }

    public static ForensicTimelineEntry Normalize(RawEventXml raw)
    {
        ArgumentNullException.ThrowIfNull(raw);

        // A character reference to a character that XML does not allow is read as the character, and
        // the characters that are written out are replaced before the text is read at all. What is
        // left in the tree is replaced after it, so that no control character reaches a record: a
        // value is chosen by whoever produced the event.
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, CheckCharacters = false };
        XDocument doc;
        using (var sr = new StringReader(SafeText.Printable(raw.Xml, keepLineBreaks: true)))
        using (var xr = XmlReader.Create(sr, settings))
        {
            doc = XDocument.Load(xr);
        }

        foreach (var text in doc.DescendantNodes().OfType<XText>())
            text.Value = SafeText.Printable(text.Value, keepLineBreaks: true);
        foreach (var attribute in doc.Descendants().Attributes())
            attribute.Value = SafeText.Printable(attribute.Value, keepLineBreaks: true);

        var root = doc.Root ?? throw new FormatException("Event XML has no root element.");
        var system = root.Element(EventNs + "System")
            ?? throw new FormatException("Event XML is missing <System>.");

        var eventIdText = system.Element(EventNs + "EventID")?.Value
            ?? throw new FormatException("Event XML is missing EventID.");
        if (!int.TryParse(eventIdText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var eventId))
            throw new FormatException($"Invalid EventID: {eventIdText}");

        var timeText = system.Element(EventNs + "TimeCreated")?.Attribute("SystemTime")?.Value
            ?? throw new FormatException("Event XML is missing TimeCreated/@SystemTime.");
        if (!DateTimeOffset.TryParse(
                timeText,
                CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
                out var timeUtc))
            throw new FormatException($"Invalid SystemTime: {timeText}");

        long? recordId = null;
        var recordIdText = system.Element(EventNs + "EventRecordID")?.Value;
        if (!string.IsNullOrWhiteSpace(recordIdText)
            && long.TryParse(recordIdText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedRecordId))
        {
            recordId = parsedRecordId;
        }

        var channel = system.Element(EventNs + "Channel")?.Value;
        if (string.IsNullOrWhiteSpace(channel)) channel = raw.ChannelHint;

        var provider = system.Element(EventNs + "Provider")?.Attribute("Name")?.Value ?? string.Empty;
        var securityUserId = system.Element(EventNs + "Security")?.Attribute("UserID")?.Value;

        var fields = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var eventData = root.Element(EventNs + "EventData");
        if (eventData is not null)
        {
            foreach (var data in eventData.Elements(EventNs + "Data"))
            {
                var name = data.Attribute("Name")?.Value;
                if (!string.IsNullOrWhiteSpace(name))
                {
                    fields[name] = data.Value;
                }
            }
        }

        // RDP Operational logs (LSM 21-25, RCM 1149) store fields inside <UserData><EventXML>
        var userData = root.Element(EventNs + "UserData");
        if (userData is not null)
        {
            foreach (var elem in userData.Descendants())
            {
                if (!elem.HasElements && !string.IsNullOrWhiteSpace(elem.Name.LocalName))
                {
                    fields[elem.Name.LocalName] = elem.Value;
                }
            }
        }

        var category = Classify(channel, provider, eventId);
        int? logonType = null;
        if (fields.TryGetValue("LogonType", out var ltText)
            && int.TryParse(ltText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedLt))
        {
            logonType = parsedLt;
        }

        // Extract normalized account, session, logon, and network attributes across channels
        var (accountName, accountDomain) = ExtractAccount(fields);
        var accountSid = FirstNonEmpty(fields, "TargetUserSid", "UserSid", "SubjectUserSid")
            ?? CleanPlaceholder(securityUserId);
        var sessionId = FirstNonEmpty(fields, "SessionID", "Session", "TSId");
        var logonId = FirstNonEmpty(fields, "TargetLogonId", "SubjectLogonId");
        var sourceIp = CleanPlaceholder(FirstNonEmpty(fields, "IpAddress", "Address", "Param3", "ClientAddress"));
        var workstation = CleanPlaceholder(FirstNonEmpty(fields, "WorkstationName", "ClientName"));
        var targetServer = CleanPlaceholder(FirstNonEmpty(fields, "TargetServerName"));

        return new ForensicTimelineEntry(
            timeUtc,
            raw.Host,
            channel,
            eventId,
            recordId,
            category,
            CleanPlaceholder(accountSid),
            accountName,
            accountDomain,
            CleanPlaceholder(sessionId),
            CleanPlaceholder(logonId),
            logonType,
            sourceIp,
            workstation,
            targetServer,
            raw.ArtifactSha256,
            fields);
    }

    internal static ForensicEventCategory Classify(string channel, string provider, int eventId)
    {
        if (channel.Equals(SecurityChannel, StringComparison.OrdinalIgnoreCase))
        {
            return eventId switch
            {
                4624 => ForensicEventCategory.LogonSuccess,
                4625 => ForensicEventCategory.LogonFailed,
                4634 or 4647 => ForensicEventCategory.Logoff,
                4648 => ForensicEventCategory.ExplicitCredentials,
                4672 => ForensicEventCategory.SpecialPrivilegeLogon,
                4778 => ForensicEventCategory.RdpSessionReconnect,
                4779 => ForensicEventCategory.RdpSessionDisconnect,
                4800 => ForensicEventCategory.SessionLock,
                4801 => ForensicEventCategory.SessionUnlock,
                1102 => ForensicEventCategory.LogCleared,
                _ => ForensicEventCategory.Unknown
            };
        }

        if (channel.Equals(SystemChannel, StringComparison.OrdinalIgnoreCase))
        {
            return eventId switch
            {
                7001 when provider.Contains("Winlogon", StringComparison.OrdinalIgnoreCase) || provider.Length == 0 => ForensicEventCategory.LogonSuccess,
                7002 when provider.Contains("Winlogon", StringComparison.OrdinalIgnoreCase) || provider.Length == 0 => ForensicEventCategory.Logoff,
                104 => ForensicEventCategory.LogCleared,
                6005 => ForensicEventCategory.SystemBoot,
                6006 => ForensicEventCategory.SystemShutdown,
                6008 => ForensicEventCategory.UnexpectedShutdown,
                _ => ForensicEventCategory.Unknown
            };
        }

        if (channel.Equals(UserProfileServiceChannel, StringComparison.OrdinalIgnoreCase))
        {
            return eventId switch
            {
                1 => ForensicEventCategory.ProfileLoad,
                3 => ForensicEventCategory.ProfileUnload,
                _ => ForensicEventCategory.Unknown
            };
        }

        if (channel.Equals(RdpLocalSessionManagerChannel, StringComparison.OrdinalIgnoreCase))
        {
            return eventId switch
            {
                21 => ForensicEventCategory.RdpSessionLogon,
                22 => ForensicEventCategory.RdpShellStart,
                23 => ForensicEventCategory.RdpSessionLogoff,
                24 => ForensicEventCategory.RdpSessionDisconnect,
                25 => ForensicEventCategory.RdpSessionReconnect,
                _ => ForensicEventCategory.Unknown
            };
        }

        if (channel.Equals(RdpRemoteConnectionManagerChannel, StringComparison.OrdinalIgnoreCase))
        {
            // Event 1149 is network arrival only, never proof of completed authentication.
            return eventId == 1149 ? ForensicEventCategory.RdpNetworkArrival : ForensicEventCategory.Unknown;
        }

        return ForensicEventCategory.Unknown;
    }

    private static (string? AccountName, string? AccountDomain) ExtractAccount(IReadOnlyDictionary<string, string> fields)
    {
        var user = CleanPlaceholder(FirstNonEmpty(fields, "TargetUserName", "SubjectUserName", "Param1"));
        var domain = CleanPlaceholder(FirstNonEmpty(fields, "TargetDomainName", "SubjectDomainName", "Param2"));

        // LSM 21-25 stores "DOMAIN\user" in <User>
        if (user is null && fields.TryGetValue("User", out var combined))
        {
            var cleaned = CleanPlaceholder(combined);
            if (cleaned is not null)
            {
                var slash = cleaned.IndexOf('\\');
                if (slash > 0 && slash < cleaned.Length - 1)
                {
                    domain ??= cleaned[..slash];
                    user = cleaned[(slash + 1)..];
                }
                else
                {
                    user = cleaned;
                }
            }
        }

        return (user, domain);
    }

    private static string? FirstNonEmpty(IReadOnlyDictionary<string, string> fields, params string[] keys)
    {
        foreach (var key in keys)
        {
            if (fields.TryGetValue(key, out var val) && !string.IsNullOrWhiteSpace(val))
                return val.Trim();
        }
        return null;
    }

    private static string? CleanPlaceholder(string? value)
    {
        var trimmed = value?.Trim();
        return string.IsNullOrEmpty(trimmed) || trimmed is "-" or "LOCAL" ? null : trimmed;
    }
}
