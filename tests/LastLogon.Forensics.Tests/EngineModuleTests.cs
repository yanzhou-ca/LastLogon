using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Engine;

namespace LastLogon.Forensics.Tests;

internal static class EngineModuleTests
{
    public static void Run(TestRunner runner)
    {
        runner.Test("Engine: analyzes ad-hoc folder with loose Security.xml and ProfileList.reg", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-adhoc-" + Guid.NewGuid().ToString("N"));
            try
            {
                var hostDir = Path.Combine(dir, "WS-07");
                Directory.CreateDirectory(hostDir);

                File.WriteAllText(Path.Combine(hostDir, "Security.xml"), """
                    <Events>
                      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                        <System>
                          <EventID>7001</EventID><EventRecordID>1</EventRecordID>
                          <TimeCreated SystemTime="2026-11-15T08:00:00Z" /><Channel>System</Channel>
                        </System>
                        <EventData>
                          <Data Name="UserSid">S-1-5-21-1-2-3-3003</Data>
                          <Data Name="TSId">2</Data>
                        </EventData>
                      </Event>
                      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                        <System>
                          <EventID>1102</EventID><EventRecordID>5</EventRecordID>
                          <TimeCreated SystemTime="2026-11-15T09:00:00Z" /><Channel>Security</Channel>
                        </System>
                        <UserData>
                          <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                            <SubjectUserName>intruder</SubjectUserName>
                          </LogFileCleared>
                        </UserData>
                      </Event>
                    </Events>
                    """);

                File.WriteAllText(Path.Combine(hostDir, "ProfileList.reg"), """
                    Windows Registry Editor Version 5.00

                    [HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\S-1-5-21-1-2-3-3003]
                    "ProfileImagePath"="C:\\Users\\bob"
                    """);

                var report = ForensicCaseEngine.Analyze(dir);
                TestAssert.True(!report.HasManifest, "Ad-hoc folder has no manifest.json");
                TestAssert.Equal(2, report.Artifacts.Count);
                TestAssert.Equal(2, report.Entries.Count);
                TestAssert.Equal(1, report.Profiles.Count);
                TestAssert.Equal(1, report.Sessions.Count);
                TestAssert.Equal("bob", report.Sessions[0].AccountName);
                TestAssert.True(report.HasCriticalIntegrityAlerts, "Must surface critical 1102 alert");
                TestAssert.True(report.IntegrityBannerText.Contains("INTEGRITY ALERT"), "Banner must highlight alert");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });
    }
}
