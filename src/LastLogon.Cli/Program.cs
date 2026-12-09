using LastLogon.Core;
using LastLogon.Forensics.Abstractions;
using LastLogon.Forensics.Acquisition;
using LastLogon.Forensics.Bundle;
using LastLogon.Forensics.Correlation;
using LastLogon.Forensics.Engine;
using Console = LastLogon.Cli.SafeConsole;

namespace LastLogon.Cli;

public static class Program
{
    /// <summary>
    /// What verify, analyze and correlate exit with when a case has a critical integrity finding, such as a log that
    /// was cleared or an artifact whose hash no longer matches, so that a script stops on it.
    /// </summary>
    private const int IntegrityAlertExitCode = 3;

    /// <summary>
    /// What analyze, correlate and acquire exit with when nothing is critical but nothing proves the case either:
    /// there is no manifest.json, a log could not be read, or a host was not acquired. The exit code is 0 only for a
    /// case that was verified and read completely.
    /// </summary>
    private const int IntegrityNotEstablishedExitCode = 4;

    private const int MaxWarningsPrinted = 20;

    private static int ExitCodeFor(ForensicCaseReport report)
        => report.HasCriticalIntegrityAlerts ? IntegrityAlertExitCode
            : report.IsIntegrityVerified ? 0
            : IntegrityNotEstablishedExitCode;

    public static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help")
        {
            PrintUsage();
            return 0;
        }

        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "acquire" => RunAcquire(args[1..]),
                "verify" => RunVerify(args[1..]),
                "analyze" => RunAnalyze(args[1..]),
                "correlate" => RunCorrelate(args[1..]),
                _ => UnknownCommand(args[0])
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static int RunAcquire(string[] args)
    {
        var computersArg = GetOption(args, "--computers");
        var outDir = GetOption(args, "--out");
        var caseId = GetOption(args, "--case") ?? ("CASE-" + DateTimeOffset.UtcNow.ToString("yyyyMMdd-HHmmss"));

        if (string.IsNullOrWhiteSpace(computersArg) || string.IsNullOrWhiteSpace(outDir))
        {
            Console.Error.WriteLine("Usage: lastlogon-cli acquire --computers PC1,PC2 --out <bundle-dir> [--case <id>] [--short-names]");
            return 2;
        }

        // Without a DNS domain a short name is refused, which the window answers with its choice of how a name is
        // addressed. Here the choice is a flag, and it is made by whoever runs the command, never by the data.
        if (args.Contains("--short-names", StringComparer.OrdinalIgnoreCase))
            ComputerTarget.AddressingMode = ComputerTarget.Addressing.ShortName;

        var hosts = InputParser.ParseComputers(computersArg);
        if (hosts.Any(host => !ComputerTarget.TryQualify(host, null, null, out _)))
        {
            Console.WriteLine("The DNS domain of this computer could not be determined, so a short name cannot be completed. "
                              + "Enter fully qualified names, or pass --short-names to connect to the names as they are "
                              + "(Windows then resolves them in a way that anyone on the network can answer).");
        }
        var (results, report) = ForensicCaseEngine
            .AcquireAndAnalyzeAsync(hosts, outDir, caseId, CancellationToken.None)
            .GetAwaiter().GetResult();

        var acquired = results.Count(r => r.Status == ArtifactAcquireStatus.Acquired);
        var failed = results.Count - acquired;
        Console.WriteLine($"Case '{report.CaseId}' finalized at {Path.GetFullPath(outDir)}: {acquired} acquired, {failed} skipped/failed.");
        PrintIntegrity(report);
        foreach (var r in results.Where(r => r.Status != ArtifactAcquireStatus.Acquired))
        {
            Console.WriteLine($"  [{r.Status}] {r.Host}/{r.OutputFileName}: {r.Message}");
        }

        return acquired > 0 ? ExitCodeFor(report) : 1;
    }

    private static int RunVerify(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: lastlogon-cli verify <bundle-dir>");
            return 2;
        }

        var reader = new EvidenceBundleReader(args[0]);
        var findings = reader.VerifyHashes().Concat(reader.AcquisitionGaps()).ToList();
        Console.WriteLine($"Case: {reader.Manifest.CaseId} | Artifacts: {reader.Manifest.Artifacts.Count} | Integrity issues: {findings.Count}");
        foreach (var f in findings)
        {
            Console.WriteLine($"[{f.Severity}] {f.Kind} ({f.Host}/{f.Channel}): {f.Details}");
        }

        // A hash that does not match is critical. What was not acquired is not a change to what is there, but it leaves the
        // case incomplete, so it is not a bundle that verified either.
        if (findings.Any(f => f.Severity == IntegritySeverity.Critical)) return IntegrityAlertExitCode;
        if (findings.Count > 0) return IntegrityNotEstablishedExitCode;

        // Nothing to verify is not a bundle that verified.
        if (reader.Manifest.Artifacts.Count > 0) return 0;

        Console.WriteLine("INTEGRITY UNKNOWN: the manifest lists no artifacts, so there was nothing to verify.");
        return IntegrityNotEstablishedExitCode;
    }

    private static int RunAnalyze(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: lastlogon-cli analyze <bundle-or-folder-dir> [--out <dir>]");
            return 2;
        }

        var targetDir = args[0];
        var outDir = GetOption(args, "--out") ?? Path.Combine(targetDir, "report");

        var report = ForensicCaseEngine.Analyze(targetDir);
        ForensicCaseEngine.WriteReports(report, outDir);

        Console.WriteLine($"Analyzed case '{report.CaseId}': {report.Entries.Count} events, {report.Profiles.Count} registry profiles, {report.Sessions.Count} sessions, {report.IntegrityFindings.Count} integrity findings, {report.ParseWarnings.Count} warnings.");
        PrintIntegrity(report);
        Console.WriteLine($"Reports written to: {Path.GetFullPath(outDir)}");
        return ExitCodeFor(report);
    }

    private static int RunCorrelate(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: lastlogon-cli correlate <bundle-or-folder-dir> [--account <name-or-sid>] [--ip <source-ip>]");
            return 2;
        }

        var report = ForensicCaseEngine.Analyze(args[0]);
        var account = GetOption(args, "--account");
        var ip = GetOption(args, "--ip");

        // The movements are only the ones that the logs still hold, so what is known about the logs comes first.
        PrintIntegrity(report);

        var edges = LateralMovementAnalyzer.BuildMovementGraph(report.Entries, account, ip);
        var bursts = report.FailedBursts;

        Console.WriteLine($"Lateral movement edges: {edges.Count}");
        foreach (var edge in edges)
        {
            Console.WriteLine($"  {edge.FirstSeenUtc:O} -> {edge.LastSeenUtc:O} | {edge.AccountName ?? edge.AccountSid ?? "?"} ({edge.SourceIp ?? "local"}) => {edge.DestinationHost} [{edge.EventCount} events]");
        }

        Console.WriteLine($"Failed-logon bursts: {bursts.Count}");
        foreach (var b in bursts)
        {
            Console.WriteLine($"  {b.WindowStartUtc:O}..{b.WindowEndUtc:O} | {b.SourceIp ?? "local"} => {b.Host}: {b.FailureCount} failures ({string.Join(", ", b.TargetedAccounts)})");
        }

        return ExitCodeFor(report);
    }

    /// <summary>
    /// Says what is known about the integrity of the case, and what could not be read, so that a case
    /// that was not read completely never looks clean.
    /// </summary>
    private static void PrintIntegrity(ForensicCaseReport report)
    {
        Console.WriteLine(report.IntegrityBannerText);
        foreach (var warning in report.ParseWarnings.Take(MaxWarningsPrinted))
        {
            Console.WriteLine($"  warning: {warning}");
        }

        if (report.ParseWarnings.Count > MaxWarningsPrinted)
            Console.WriteLine($"  and {report.ParseWarnings.Count - MaxWarningsPrinted} more warning(s).");
    }

    private static string? GetOption(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static int UnknownCommand(string command)
    {
        Console.Error.WriteLine($"Unknown command: {command}");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("LastLogon DFIR CLI (.NET 10)");
        Console.WriteLine("  acquire --computers PC1,PC2 --out <dir> [--case <id>] [--short-names]  Read-only SMB acquisition into a SHA-256 bundle");
        Console.WriteLine("  verify <bundle-dir>                                    Verify SHA-256 hashes of all artifacts");
        Console.WriteLine("  analyze <bundle-or-folder> [--out <dir>]               Normalize EVTX + ProfileList, check integrity & sessions");
        Console.WriteLine("  correlate <bundle-or-folder> [--account <id>] [--ip]   Build cross-host lateral movement & brute-force summary");
        Console.WriteLine($"Exit code {IntegrityAlertExitCode}: verify, analyze or correlate found a critical integrity problem (a cleared log, a hash mismatch).");
        Console.WriteLine($"Exit code {IntegrityNotEstablishedExitCode}: nothing critical, but nothing proves the case either (no manifest.json, a log that could not be read, a host that was not acquired).");
    }
}
