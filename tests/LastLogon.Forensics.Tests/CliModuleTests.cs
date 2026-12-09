using LastLogon.Core;
using LastLogon.Forensics.Abstractions;

namespace LastLogon.Forensics.Tests;

internal static class CliModuleTests
{
    private const string ClearedLogXml = """
        <Events>
          <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
              <EventID>1102</EventID><EventRecordID>11</EventRecordID>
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

    public static void Run(TestRunner runner)
    {
        runner.Test("CLI: acquire refuses a computer name that is not a host name and creates nothing", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-cli-bad-" + Guid.NewGuid().ToString("N"));
            var error = new StringWriter();
            var previousError = Console.Error;
            Console.SetError(error);
            try
            {
                var exitCode = LastLogon.Cli.Program.Main(new[] { "acquire", "--computers", "10.1.2.3", "--out", dir });

                TestAssert.Equal(1, exitCode);
                TestAssert.True(
                    error.ToString().Contains("not a valid computer name"),
                    "the name has to be named as not valid: " + error);
                TestAssert.True(!Directory.Exists(dir), "nothing is created for a name that is refused");
            }
            finally
            {
                Console.SetError(previousError);
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // Without a DNS domain a short name is refused, and the tool has no window with a choice of how a name is
        // addressed, so the command line has to be able to make that choice.
        runner.Test("CLI: acquire --short-names uses the names as they are", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-cli-short-" + Guid.NewGuid().ToString("N"));
            var previousMode = ComputerTarget.AddressingMode;
            try
            {
                LastLogon.Cli.Program.Main(new[] { "acquire", "--computers", "ll-no-such-computer", "--short-names", "--out", dir });

                TestAssert.Equal(ComputerTarget.Addressing.ShortName, ComputerTarget.AddressingMode);
            }
            finally
            {
                ComputerTarget.AddressingMode = previousMode;
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // The tool is used in scripts. A log that was cleared has to stop one, and a correlation of a case with
        // a cleared log must say so, because the movements it lists are only the ones that were left behind.
        runner.Test("CLI: analyze and correlate print the verdict and exit with 3 when a log was cleared", () =>
            EngineModuleTests.WithBundle(
                writer => writer.AddArtifact(
                    "PC-CLR", EvidenceArtifactKind.EvtxSecurity, "Security.xml", EngineModuleTests.Utf8(ClearedLogXml)),
                dir =>
                {
                    var analyze = Execute("analyze", dir);
                    TestAssert.Equal(3, analyze.ExitCode);
                    TestAssert.True(analyze.Output.Contains("INTEGRITY ALERT"), analyze.Output);

                    var correlate = Execute("correlate", dir);
                    TestAssert.Equal(3, correlate.ExitCode);
                    TestAssert.True(correlate.Output.Contains("INTEGRITY ALERT"), correlate.Output);
                }));

        runner.Test("CLI: analyze exits with 0 and says Integrity OK for a bundle with nothing against it", () =>
            EngineModuleTests.WithBundle(
                writer => writer.AddArtifact(
                    "PC-OK", EvidenceArtifactKind.EvtxSecurity, "Security.xml", EngineModuleTests.Utf8(EngineModuleTests.CleanSecurityXml)),
                dir =>
                {
                    var analyze = Execute("analyze", dir);

                    TestAssert.Equal(0, analyze.ExitCode);
                    TestAssert.True(analyze.Output.Contains("Integrity OK"), analyze.Output);
                }));

        // What a terminal does with the escape character is up to the attacker who typed it into the name of a
        // logon: it can move the cursor up and erase the line that says the integrity is not OK.
        runner.Test("CLI: correlate does not print control characters that came out of the evidence", () =>
        {
            const string xml = """
                <Events>
                  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
                    <System>
                      <EventID>4624</EventID><EventRecordID>10</EventRecordID>
                      <TimeCreated SystemTime="2026-11-15T10:00:00Z" /><Channel>Security</Channel>
                    </System>
                    <EventData>
                      <Data Name="TargetUserName">adm&#x1B;[2Kin</Data>
                      <Data Name="TargetLogonId">0x77</Data>
                      <Data Name="LogonType">10</Data>
                      <Data Name="IpAddress">10.0.0.42</Data>
                    </EventData>
                  </Event>
                </Events>
                """;

            EngineModuleTests.WithBundle(
                writer => writer.AddArtifact(
                    "PC-ESC", EvidenceArtifactKind.EvtxSecurity, "Security.xml", EngineModuleTests.Utf8(xml)),
                dir =>
                {
                    var correlate = Execute("correlate", dir);

                    TestAssert.True(!correlate.Output.Contains('\u001b'), "an escape character reached the terminal");
                    TestAssert.True(correlate.Output.Contains("adm\u241b[2Kin"), correlate.Output);
                });
        });

        // The text of a finding or a warning comes from the evidence too: a bundle that somebody else made names its
        // files as it likes, and the name of a file that is not there is printed.
        runner.Test("CLI: analyze does not print control characters that came out of a manifest", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-cli-esc-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(dir);
                File.WriteAllText(Path.Combine(dir, "manifest.json"), """
                    {
                      "schemaVersion": "1.0",
                      "caseId": "C-ESC",
                      "createdUtc": "2026-11-15T00:00:00+00:00",
                      "acquiredBy": "analyst",
                      "artifacts": [
                        {
                          "host": "PC-ESC",
                          "kind": "EvtxSecurity",
                          "relativePath": "raw/PC-ESC/Sec\u001b[2Kurity.xml",
                          "sizeBytes": 1,
                          "sha256": "00",
                          "acquiredUtc": "2026-11-15T00:00:00+00:00"
                        }
                      ]
                    }
                    """);

                var analyze = Execute("analyze", dir);

                TestAssert.True(!analyze.Output.Contains('\u001b'), "an escape character reached the terminal");
                TestAssert.True(analyze.Output.Contains("Sec\u241b[2Kurity.xml"), analyze.Output);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        // verify answers whether a bundle can be trusted, and a bundle that lacks what was asked for cannot be, however
        // well the hashes of the rest match.
        runner.Test("CLI: verify says what was not acquired and does not call the bundle verified", () =>
            EngineModuleTests.WithBundle(
                writer =>
                {
                    writer.AddArtifact("PC-GAP", EvidenceArtifactKind.EvtxSystem, "System.xml", EngineModuleTests.Utf8("<Event />"));
                    writer.RecordNotAcquired(new NotAcquiredArtifact(
                        "PC-GAP", EvidenceArtifactKind.EvtxSecurity, "Security.evtx", "AccessDenied", "Access to the path is denied."));
                },
                dir =>
                {
                    var verify = Execute("verify", dir);

                    TestAssert.Equal(4, verify.ExitCode);
                    TestAssert.True(verify.Output.Contains("AcquisitionIncomplete") && verify.Output.Contains("Security.evtx"), verify.Output);
                }));

        runner.Test("CLI: verify does not call a bundle that lists no artifacts verified", () =>
            EngineModuleTests.WithBundle(
                writer => { },
                dir =>
                {
                    var verify = Execute("verify", dir);

                    TestAssert.Equal(4, verify.ExitCode);
                    TestAssert.True(verify.Output.Contains("INTEGRITY UNKNOWN"), verify.Output);
                }));

        runner.Test("CLI: analyze exits with 4 when nothing proves that the case is unchanged", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-cli-unk-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "WS-04"));
                File.WriteAllText(Path.Combine(dir, "WS-04", "Security.xml"), EngineModuleTests.CleanSecurityXml);

                var analyze = Execute("analyze", dir);

                // A script has to be able to tell this from a case that was verified.
                TestAssert.Equal(4, analyze.ExitCode);
                TestAssert.True(analyze.Output.Contains("INTEGRITY UNKNOWN"), analyze.Output);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });

        runner.Test("CLI: analyze prints the problems that came up while reading", () =>
        {
            var dir = Path.Combine(Path.GetTempPath(), "ll-cli-warn-" + Guid.NewGuid().ToString("N"));
            try
            {
                Directory.CreateDirectory(Path.Combine(dir, "WS-03"));
                File.WriteAllText(
                    Path.Combine(dir, "WS-03", "Security.xml"),
                    "<Events><Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\"><System><EventID>4624</EventID>");

                var analyze = Execute("analyze", dir);

                TestAssert.True(analyze.Output.Contains("warning: "), analyze.Output);
            }
            finally
            {
                if (Directory.Exists(dir)) Directory.Delete(dir, true);
            }
        });
    }

    private static (int ExitCode, string Output) Execute(params string[] args)
    {
        var output = new StringWriter();
        var previous = Console.Out;
        Console.SetOut(output);
        try
        {
            return (LastLogon.Cli.Program.Main(args), output.ToString());
        }
        finally
        {
            Console.SetOut(previous);
        }
    }
}
