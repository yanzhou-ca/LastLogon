using System.Text;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Bundle;

namespace LastLogon.Forensics.Tests;

internal sealed class TestRunner
{
    public int Passed { get; private set; }
    public int Failed { get; private set; }

    public void Test(string name, Action body)
    {
        try
        {
            body();
            Passed++;
            Console.WriteLine($"[PASS] {name}");
        }
        catch (Exception ex)
        {
            Failed++;
            Console.Error.WriteLine($"[FAIL] {name}: {ex.Message}");
        }
    }
}

internal static class TestAssert
{
    public static void True(bool condition, string message)
    {
        if (!condition) throw new Exception(message);
    }

    public static void Equal<T>(T expected, T actual)
    {
        if (!EqualityComparer<T>.Default.Equals(expected, actual))
            throw new Exception($"Expected '{expected}', got '{actual}'.");
    }

    public static void Throws<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
        }
        catch (TException)
        {
            return;
        }
        throw new Exception($"Expected exception {typeof(TException).Name} was not thrown.");
    }
}

public static class Program
{
    public static int Main()
    {
        var runner = new TestRunner();

        BundleModuleTests.Run(runner);
        EvtxModuleTests.Run(runner);
        RegistryModuleTests.Run(runner);
        IntegrityModuleTests.Run(runner);
        CorrelationModuleTests.Run(runner);
        AcquisitionModuleTests.Run(runner);
        EngineModuleTests.Run(runner);
        CliModuleTests.Run(runner);

        // End-to-end CLI smoke test on an isolated temp bundle
        runner.Test("CLI: verify, analyze, and correlate end-to-end on a bundle", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-cli-e2e-" + Guid.NewGuid().ToString("N"));
            try
            {
                const string sampleXml = """
                    <Events>
                      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                        <System>
                          <EventID>4624</EventID><EventRecordID>10</EventRecordID>
                          <TimeCreated SystemTime="2026-11-15T10:00:00Z" /><Channel>Security</Channel>
                        </System>
                        <EventData>
                          <Data Name="TargetUserSid">S-1-5-21-1-2-3-1001</Data>
                          <Data Name="TargetUserName">jdoe</Data>
                          <Data Name="TargetDomainName">CORP</Data>
                          <Data Name="TargetLogonId">0x77</Data>
                          <Data Name="LogonType">10</Data>
                          <Data Name="IpAddress">10.0.0.42</Data>
                        </EventData>
                      </Event>
                      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                        <System>
                          <EventID>1102</EventID><EventRecordID>15</EventRecordID>
                          <TimeCreated SystemTime="2026-11-15T10:05:00Z" /><Channel>Security</Channel>
                        </System>
                        <UserData>
                          <LogFileCleared xmlns="http://manifests.microsoft.com/win/2004/08/windows/eventlog">
                            <SubjectUserName>Administrator</SubjectUserName>
                          </LogFileCleared>
                        </UserData>
                      </Event>
                    </Events>
                    """;

                using (var writer = new EvidenceBundleWriter(dir, "E2E-CASE"))
                {
                    using var ms = new MemoryStream(Encoding.UTF8.GetBytes(sampleXml));
                    writer.AddArtifact("PC-E2E", EvidenceArtifactKind.EvtxSecurity, "Security.xml", ms);
                    writer.FinalizeManifest();
                }

                TestAssert.Equal(0, LastLogon.Cli.Program.Main(new[] { "verify", dir }));
                // The sample bundle contains a cleared Security log, which is a critical finding, and analyze and
                // correlate exit with 3 for one, the code that verify uses for a bundle that does not verify.
                TestAssert.Equal(3, LastLogon.Cli.Program.Main(new[] { "analyze", dir }));
                TestAssert.Equal(3, LastLogon.Cli.Program.Main(new[] { "correlate", dir, "--account", "jdoe" }));

                var reportDir = Path.Combine(dir, "report");
                TestAssert.True(File.Exists(Path.Combine(reportDir, "timeline.csv")), "timeline.csv missing");
                TestAssert.True(File.Exists(Path.Combine(reportDir, "timeline.jsonl")), "timeline.jsonl missing");
                TestAssert.True(File.Exists(Path.Combine(reportDir, "integrity.json")), "integrity.json missing");
                TestAssert.True(File.Exists(Path.Combine(reportDir, "sessions.json")), "sessions.json missing");

                var integrityJson = File.ReadAllText(Path.Combine(reportDir, "integrity.json"));
                TestAssert.True(integrityJson.Contains("AuditLogCleared") && integrityJson.Contains("RecordIdGap"),
                    "integrity.json must include both 1102 clear and RecordID gap");
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        Console.WriteLine($"Total: {runner.Passed} passed, {runner.Failed} failed.");
        return runner.Failed == 0 ? 0 : 1;
    }
}
