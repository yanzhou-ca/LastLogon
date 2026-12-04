using LastLogon.Forensics.Acquisition;
using LastLogon.Forensics.Bundle;
using LastLogon.Forensics.Correlation;
using LastLogon.Forensics.Engine;

namespace LastLogon.Cli;

public static class Program
{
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
            Console.Error.WriteLine("Usage: lastlogon-cli acquire --computers PC1,PC2 --out <bundle-dir> [--case <id>]");
            return 2;
        }

        var hosts = computersArg.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries);
        var (results, report) = ForensicCaseEngine
            .AcquireAndAnalyzeAsync(hosts, outDir, caseId, CancellationToken.None)
            .GetAwaiter().GetResult();

        var acquired = results.Count(r => r.Status == ArtifactAcquireStatus.Acquired);
        var failed = results.Count - acquired;
        Console.WriteLine($"Case '{report.CaseId}' finalized at {Path.GetFullPath(outDir)}: {acquired} acquired, {failed} skipped/failed.");
        Console.WriteLine(report.IntegrityBannerText);
        foreach (var r in results.Where(r => r.Status != ArtifactAcquireStatus.Acquired))
        {
            Console.WriteLine($"  [{r.Status}] {r.Host}/{r.OutputFileName}: {r.Message}");
        }

        return acquired > 0 ? 0 : 1;
    }

    private static int RunVerify(string[] args)
    {
        if (args.Length < 1)
        {
            Console.Error.WriteLine("Usage: lastlogon-cli verify <bundle-dir>");
            return 2;
        }

        var reader = new EvidenceBundleReader(args[0]);
        var findings = reader.VerifyHashes();
        Console.WriteLine($"Case: {reader.Manifest.CaseId} | Artifacts: {reader.Manifest.Artifacts.Count} | Integrity issues: {findings.Count}");
        foreach (var f in findings)
        {
            Console.WriteLine($"[{f.Severity}] {f.Kind} ({f.Host}/{f.Channel}): {f.Details}");
        }
        return findings.Count == 0 ? 0 : 3;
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
        Console.WriteLine(report.IntegrityBannerText);
        Console.WriteLine($"Reports written to: {Path.GetFullPath(outDir)}");
        return 0;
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

        return 0;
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
        Console.WriteLine("  acquire --computers PC1,PC2 --out <dir> [--case <id>]  Read-only SMB acquisition into a SHA-256 bundle");
        Console.WriteLine("  verify <bundle-dir>                                    Verify SHA-256 hashes of all artifacts");
        Console.WriteLine("  analyze <bundle-or-folder> [--out <dir>]               Normalize EVTX + ProfileList, check integrity & sessions");
        Console.WriteLine("  correlate <bundle-or-folder> [--account <id>] [--ip]   Build cross-host lateral movement & brute-force summary");
    }
}
