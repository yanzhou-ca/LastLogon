using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Evtx;

namespace LastLogon.Forensics.Tests;

internal static class EvtxModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Evtx: normalizes Security 4624, 4648, and 1102 accurately", () =>
        {
            const string xml = """
                <Events>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Security-Auditing" />
                      <EventID>4624</EventID>
                      <EventRecordID>101</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:00:00.0000000Z" />
                      <Channel>Security</Channel>
                    </System>
                    <EventData>
                      <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
                      <Data Name="TargetUserName">jdoe</Data>
                      <Data Name="TargetDomainName">CORP</Data>
                      <Data Name="TargetLogonId">0x99a1</Data>
                      <Data Name="LogonType">10</Data>
                      <Data Name="IpAddress">10.1.2.3</Data>
                    </EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Security-Auditing" />
                      <EventID>4648</EventID>
                      <EventRecordID>102</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:05:00.0000000Z" />
                      <Channel>Security</Channel>
                    </System>
                    <EventData>
                      <Data Name="SubjectUserName">jdoe</Data>
                      <Data Name="TargetUserName">admin2</Data>
                      <Data Name="TargetServerName">DC-01.corp.local</Data>
                    </EventData>
                  </Event>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <Provider Name="Microsoft-Windows-Eventlog" />
                      <EventID>1102</EventID>
                      <EventRecordID>103</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T08:10:00.0000000Z" />
                      <Channel>Security</Channel>
                    </System>
                    <UserData>
                      <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                        <SubjectUserSid>S-1-5-21-1-2-3-500</SubjectUserSid>
                        <SubjectUserName>Administrator</SubjectUserName>
                        <SubjectDomainName">CORP</SubjectDomainName>
                      </LogFileCleared>
                    </UserData>
                  </Event>
                </Events>
                """;
            // Fix typo in XML test literal above cleanly
            var cleanXml = xml.Replace("<SubjectDomainName\">", "<SubjectDomainName>");
            using var ms = new MemoryStream(Encoding.UTF8.GetBytes(cleanXml));
            var reader = new XmlEvtxRecordReader();
            var entries = reader.ReadEvents(ms, "PC-01", "Security", "sha-1")
                .Select(ForensicEventNormalizer.Normalize)
                .ToList();

            TestAssert.Equal(3, entries.Count);
            TestAssert.Equal(ForensicEventCategory.LogonSuccess, entries[0].Category);
            TestAssert.Equal("10.1.2.3", entries[0].SourceIp);
            TestAssert.Equal(10, entries[0].LogonType);
            TestAssert.Equal(ForensicEventCategory.ExplicitCredentials, entries[1].Category);
            TestAssert.Equal("DC-01.corp.local", entries[1].TargetServerName);
            TestAssert.Equal(ForensicEventCategory.LogCleared, entries[2].Category);
            TestAssert.Equal("Administrator", entries[2].AccountName);
        });

        runner.Test("Evtx: classifies RDP 1149 strictly as RdpNetworkArrival and LSM 21 as RdpSessionLogon", () =>
        {
            const string rcm1149 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>1149</EventID>
                    <EventRecordID>50</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T09:00:00Z" />
                    <Channel>Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational</Channel>
                  </System>
                  <UserData>
                    <EventXML xmlns="Event_NS">
                      <Param1>jdoe</Param1>
                      <Param2>CORP</Param2>
                      <Param3>10.9.9.9</Param3>
                    </EventXML>
                  </UserData>
                </Event>
                """;
            const string lsm21 = """
                <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                  <System>
                    <EventID>21</EventID>
                    <EventRecordID>70</EventRecordID>
                    <TimeCreated SystemTime="2026-11-15T09:00:05Z" />
                    <Channel>Microsoft-Windows-TerminalServices-LocalSessionManager/Operational</Channel>
                  </System>
                  <UserData>
                    <EventXML xmlns="Event_NS">
                      <User>CORP\jdoe</User>
                      <SessionID>4</SessionID>
                      <Address>10.9.9.9</Address>
                    </EventXML>
                  </UserData>
                </Event>
                """;

            var e1149 = ForensicEventNormalizer.Normalize(new RawEventXml("PC-02", "RCM", rcm1149, null));
            TestAssert.Equal(ForensicEventCategory.RdpNetworkArrival, e1149.Category);
            TestAssert.Equal("10.9.9.9", e1149.SourceIp);

            var e21 = ForensicEventNormalizer.Normalize(new RawEventXml("PC-02", "LSM", lsm21, null));
            TestAssert.Equal(ForensicEventCategory.RdpSessionLogon, e21.Category);
            TestAssert.Equal("jdoe", e21.AccountName);
            TestAssert.Equal("CORP", e21.AccountDomain);
            TestAssert.Equal("4", e21.SessionId);
        });
    }
}
