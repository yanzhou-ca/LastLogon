using System.Text.RegularExpressions;
using Xunit;

namespace LastLogon.Tests;

/// <summary>
/// Guards the rule that <see cref="LastLogon.Core.ComputerTarget"/> states for itself: every
/// connection to a computer goes through it, so that all of them address the same host and none
/// falls back to a short name, which anyone on the network can answer. The DFIR acquirer was
/// written later and built its own paths, which is how the rule came to be broken without any
/// test noticing. The checks read the source, because nothing else can see a connection that
/// bypasses the type.
/// </summary>
public class ConnectionChokePointTests
{
    private const string Remedy =
        "Go through ComputerTarget (Qualify, UncPath) and TcpPortProbe: they refuse a name that is not a host "
        + "name and a short name that cannot be completed with the DNS domain.";

    [Fact]
    public void OnlyComputerTargetBuildsTheUncPathOfAComputer()
    {
        var offenders = Find((line, _) => UncBuiltFromVariable.IsMatch(line), except: "ComputerTarget.cs");

        Assert.True(offenders.Count == 0, "These build a UNC path themselves. " + Remedy + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [Theory]
    [InlineData("""var path = $@"\\{host}\C$";""")]
    [InlineData("""var path = @$"\\{host}\C$";""")]
    [InlineData("""var path = $"\\\\{host}\\C$";""")]
    [InlineData("""var path = string.Format(@"\\{0}\C$", host);""")]
    [InlineData("""var path = @"\\" + host + @"\C$";""")]
    [InlineData("""var path = @"\\"+host+@"\C$";""")]
    [InlineData("""var path = "\\\\" + host;""")]
    [InlineData("""var path = "\\\\"+host;""")]
    [InlineData("""var path = string.Concat(@"\\", host, @"\C$");""")]
    [InlineData("""var path = Path.Combine(@"\\", host, "C$");""")]
    [InlineData("""var path = string.Join(@"\\", "", host);""")]
    [InlineData("""" var path = $"""\\{host}\C$"""; """")]
    public void TheGuardRecognisesEveryWayToBuildTheUncPathOfAComputer(string line)
    {
        Assert.Matches(UncBuiltFromVariable, line);
    }

    [Theory]
    // The registry export reader unescapes a value with a bare "\\".
    [InlineData("""path = value[1..^1].Replace(@"\\", @"\");""")]
    [InlineData("""var separator = @"\\";""")]
    [InlineData("""var example = @"\\server\share is only an example";""")]
    // In an escaped string "\\" is one backslash: it separates a domain from an account.
    [InlineData("""var account = domain + "\\" + user;""")]
    public void TheGuardIgnoresTextThatIsNoUncPathBuiltFromAVariable(string line)
    {
        Assert.DoesNotMatch(UncBuiltFromVariable, line);
    }

    [Fact]
    public void OnlyTcpPortProbeOpensASocketToAComputer()
    {
        var offenders = Find(
            (line, _) => line.Contains("TcpClient") || line.Contains(".ConnectAsync(") || NewSocket.IsMatch(line),
            except: "TcpPortProbe.cs");

        Assert.True(offenders.Count == 0, "These connect to a host name themselves. " + Remedy + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [Fact]
    public void EveryEventLogSessionIsOpenedOnAQualifiedName()
    {
        // The name may be on the next line when the call is wrapped.
        var offenders = Find(
            (line, next) => NewEventLogSession.IsMatch(line) && !(line + next).Contains("ComputerTarget.Qualify("),
            except: null);

        Assert.True(offenders.Count == 0, "These open a remote event log on a name that was not qualified. " + Remedy + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [Fact]
    public void NoCodeOpensTheRegistryOrAPipeOfAnotherComputer()
    {
        var offenders = Find(ReachesAnotherComputerByName, except: null);

        Assert.True(offenders.Count == 0, "These reach another computer by name themselves. " + Remedy + Environment.NewLine + string.Join(Environment.NewLine, offenders));
    }

    [Theory]
    [InlineData("""var key = RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, host);""", "")]
    [InlineData("""using var pipe = new NamedPipeClientStream(host, "svcctl");""", "")]
    [InlineData("""using var pipe = new System.IO.Pipes.NamedPipeClientStream(host, "svcctl");""", "")]
    [InlineData("using var pipe = new NamedPipeClientStream(", """    host, "svcctl");""")]
    public void TheGuardRecognisesARemoteRegistryAndARemotePipe(string line, string next)
    {
        Assert.True(ReachesAnotherComputerByName(line, next), line);
    }

    [Theory]
    [InlineData("""using var pipe = new NamedPipeClientStream(".", "svcctl");""", "")]
    [InlineData("using var pipe = new NamedPipeClientStream(", """    ".", "svcctl");""")]
    public void TheGuardIgnoresAPipeOnThisComputer(string line, string next)
    {
        Assert.False(ReachesAnotherComputerByName(line, next), line);
    }

    // The name may be on the next line when the call is wrapped; "." is this computer.
    private static bool ReachesAnotherComputerByName(string line, string next) =>
        OpenRemoteRegistry.IsMatch(line)
        || (NewNamedPipe.IsMatch(line) && !NewLocalNamedPipe.IsMatch(line + next));

    // A UNC prefix that is followed by a variable, however the string is built. The prefix is written with two
    // backslashes in a verbatim or a raw string and with four in an escaped one: an escaped "\\" is a single
    // backslash, as in domain + "\\" + user, and is not a prefix.
    private static readonly Regex UncBuiltFromVariable = new(
        """"
        # An interpolated or a formatted string that starts with the prefix.
        (?:@\$?"|"{3,})\\\\\{ | "\\\\\\\\\{
        # A prefix that a name is appended to.
        | (?:@"\\\\|"\\\\\\\\)"\s*\+
        # A prefix that is the first part of a Concat, a Combine or a Join.
        | \b(?:Concat|Combine|Join)\s*\(\s*\$?(?:@"\\\\|"\\\\\\\\)"
        """",
        RegexOptions.IgnorePatternWhitespace);

    // With or without the namespace in front of the type.
    private static readonly Regex OpenRemoteRegistry = new(@"\bOpenRemoteBaseKey\s*\(");
    private static readonly Regex NewNamedPipe = new(@"new\s+(\w+\.)*NamedPipeClientStream\s*\(");
    private static readonly Regex NewLocalNamedPipe = new(@"new\s+(\w+\.)*NamedPipeClientStream\s*\(\s*""\.""\s*,");
    private static readonly Regex NewSocket = new(@"new\s+(\w+\.)*Socket\s*\(");
    private static readonly Regex NewEventLogSession = new(@"new\s+(\w+\.)*EventLogSession\s*\(");

    // A tripwire and not a proof: it knows the ways that a connection is written today. A new way to connect to a
    // computer has to be added to it, and a connection that none of these catches is found in review.
    private static List<string> Find(Func<string, string, bool> isOffence, string? except)
    {
        var root = RepositoryRoot();
        var offenders = new List<string>();

        foreach (var file in ProductionSources(root))
        {
            if (except is not null && Path.GetFileName(file).Equals(except, StringComparison.OrdinalIgnoreCase)) continue;

            var lines = File.ReadAllLines(file);
            for (var index = 0; index < lines.Length; index++)
            {
                var next = index + 1 < lines.Length ? lines[index + 1] : string.Empty;
                if (isOffence(lines[index], next))
                    offenders.Add($"{Path.GetRelativePath(root, file)}:{index + 1}: {lines[index].Trim()}");
            }
        }

        return offenders;
    }

    /// <summary>The program: the window in the root folder, the core and the forensic modules. Not the tests.</summary>
    private static IEnumerable<string> ProductionSources(string root)
    {
        var folders = new[] { Path.Combine(root, "LastLogon.Core"), Path.Combine(root, "src") };
        var files = folders
            .Where(Directory.Exists)
            .SelectMany(folder => Directory.EnumerateFiles(folder, "*.cs", SearchOption.AllDirectories))
            .Concat(Directory.EnumerateFiles(root, "*.cs", SearchOption.TopDirectoryOnly))
            .Where(file => !IsBuildOutput(file))
            .ToList();

        // A guard that finds nothing to read would pass for the wrong reason.
        Assert.True(files.Count > 10, $"Only {files.Count} source files were found under {root}.");
        return files;
    }

    private static bool IsBuildOutput(string file)
    {
        var parts = file.Split(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return parts.Contains("bin") || parts.Contains("obj");
    }

    private static string RepositoryRoot()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            if (File.Exists(Path.Combine(directory.FullName, "LastLogon.slnx"))) return directory.FullName;
        }

        throw new InvalidOperationException("The repository root (the folder with LastLogon.slnx) was not found above " + AppContext.BaseDirectory);
    }
}
