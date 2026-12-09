using LastLogon.Core;
using Xunit;

namespace LastLogon.Tests;

public class InputParserTests
{
    [Theory]
    [InlineData("pc01")]
    [InlineData("PC-01")]
    [InlineData("a")]
    [InlineData("pc01.corp.example")]
    [InlineData("pc01.corp.example.com")]
    [InlineData("pc_01")]
    [InlineData("3com.corp.example")]       // only the last label decides whether a name is a number
    [InlineData("pc01.10.corp.example")]
    public void IsValidComputerName_AcceptsHostNames(string name)
        => Assert.True(InputParser.IsValidComputerName(name));

    [Theory]
    [InlineData("")]
    [InlineData(@"\\attacker\share")]
    [InlineData("attacker:445")]
    [InlineData("-pc01")]
    [InlineData("pc01-")]
    [InlineData("pc01.")]
    [InlineData(".pc01")]
    [InlineData("pc..01")]
    [InlineData("pc01..corp")]
    [InlineData("pc 01")]
    [InlineData("10.1.2.3")]                // an address is not a name: it can only be answered by the host it names
    [InlineData("127.1")]
    [InlineData("2130706433")]              // 127.0.0.1 written as one number
    [InlineData("0x7f000001")]              // the same in hexadecimal, which Windows also reads as an address
    [InlineData("0x7f.1")]
    [InlineData("pc01.corp.123")]
    [InlineData("2001-db8--66.ipv6-literal.net")]            // Windows turns this into 2001:db8::66 without asking DNS
    [InlineData("0-0-0-0-0-ffff-a01-203.IPV6-LITERAL.NET")]  // and this one into ::ffff:10.1.2.3, whatever the case
    public void IsValidComputerName_RejectsAnythingThatCouldAddressAnotherHost(string name)
        => Assert.False(InputParser.IsValidComputerName(name));

    [Theory]
    [InlineData("alice")]
    [InlineData("jane.doe")]
    [InlineData("user_name")]
    [InlineData("O'Brien")]
    [InlineData("=cmd('calc'!A0)")]
    [InlineData("user#1")]
    public void IsSafeProfileFolderName_AcceptsNamesWindowsAllows(string name)
        => Assert.True(InputParser.IsSafeProfileFolderName(name));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("..\\..\\Windows")]
    [InlineData("../../Windows")]
    [InlineData("a\"b")]
    [InlineData("a/b")]
    [InlineData("a\\b")]
    [InlineData("a|b")]
    [InlineData("a*b")]
    [InlineData("a?b")]
    [InlineData("a:b")]
    [InlineData("a<b")]
    [InlineData("a>b")]
    [InlineData("a\r\nb")]
    public void IsSafeProfileFolderName_RejectsNamesThatCouldEscapeAPathOrCommandLine(string? name)
        => Assert.False(InputParser.IsSafeProfileFolderName(name));

    // The message is shown next to the field, so it has to say which entry is wrong and what
    // would be right: a list of fifty names is no help without that.
    [Fact]
    public void ParseComputers_NamesTheEntryThatIsNotAComputerName()
    {
        var error = Assert.Throws<FormatException>(() => InputParser.ParseComputers("pc01 pc!02 pc03"));

        Assert.Contains("pc!02", error.Message);
        Assert.Contains("letters, digits, hyphens and underscores", error.Message);
    }

    [Fact]
    public void ParseComputers_SaysThatAnAddressIsNotAComputerName()
    {
        var error = Assert.Throws<FormatException>(() => InputParser.ParseComputers("pc01 10.1.2.3"));

        Assert.Contains("10.1.2.3", error.Message);
        Assert.Contains("IP address", error.Message);
    }

    [Fact]
    public void ParseComputers_ShortensAVeryLongEntryInTheMessage()
    {
        var entry = new string('a', 300) + "_";

        var error = Assert.Throws<FormatException>(() => InputParser.ParseComputers(entry));

        Assert.True(error.Message.Length < 250, "the whole entry was copied into the message");
        Assert.Contains("…", error.Message);
    }

    [Theory]
    [InlineData("90", 90)]
    [InlineData("1", 1)]
    [InlineData(" 30 ", 30)]
    [InlineData("3650", 3650)]
    public void TryParseStaleDays_AcceptsAWholeNumberOfDays(string text, int expected)
    {
        Assert.True(InputParser.TryParseStaleDays(text, out var days));
        Assert.Equal(expected, days);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("-5")]
    [InlineData("abc")]
    [InlineData("1.5")]
    [InlineData("9 0")]
    [InlineData("3651")]
    [InlineData("99999999999")]
    public void TryParseStaleDays_RejectsAnythingElse(string? text)
        => Assert.False(InputParser.TryParseStaleDays(text, out _));
}

// ComputerTarget keeps its addressing mode and DNS domain in static fields. The tests that change them and the tests
// that read them run one after another, because xUnit runs the test classes in parallel.
[Collection("ComputerTarget static state")]
public class ComputerTargetTests
{
    [Fact]
    public void Qualify_UsesTheGivenDomain()
        => Assert.Equal("pc01.corp.example", ComputerTarget.Qualify("pc01", "corp.example"));

    // A short name that cannot be completed with a domain is not connected to as it is: Windows would
    // resolve it with LLMNR or NetBIOS, which anyone on the same network can answer.
    [Fact]
    public void Qualify_RefusesAShortNameWhenTheDomainIsUnusable()
    {
        Assert.Throws<InvalidOperationException>(() => ComputerTarget.Qualify("pc01", "corp/share"));
        Assert.Throws<InvalidOperationException>(() => ComputerTarget.Qualify("pc01", ""));
    }

    [Fact]
    public void Qualify_KeepsTheShortNameInShortNameModeWhateverTheDomain()
        => Assert.Equal("pc01", ComputerTarget.Qualify("pc01", "", ComputerTarget.Addressing.ShortName));

    [Fact]
    public void Qualify_LeavesAFullyQualifiedNameAlone()
        => Assert.Equal("pc01.other.example", ComputerTarget.Qualify("pc01.other.example", "corp.example"));

    [Fact]
    public void Qualify_NeedsNoDomainForAFullNameOrLocalhost()
    {
        Assert.Equal("pc01.other.example", ComputerTarget.Qualify("pc01.other.example", ""));
        Assert.Equal("localhost", ComputerTarget.Qualify("localhost", ""));
    }

    // Every connection is made to the name that comes out of Qualify, so what goes in has to be a host name.
    [Theory]
    [InlineData(@"\\attacker\share")]
    [InlineData("attacker:445")]
    [InlineData("10.1.2.3")]
    [InlineData("")]
    public void Qualify_RefusesAnythingThatIsNotAHostName(string name)
        => Assert.Throws<ArgumentException>(() => ComputerTarget.Qualify(name, "corp.example"));

    [Fact]
    public void TryQualify_SaysWhetherANameCanBeAddressedWithoutThrowing()
    {
        Assert.True(ComputerTarget.TryQualify("pc01", "corp.example", null, out var host));
        Assert.Equal("pc01.corp.example", host);

        // The name is still handed back, so that it can be shown; it must not be connected to.
        Assert.False(ComputerTarget.TryQualify("pc01", "", null, out host));
        Assert.Equal("pc01", host);

        Assert.False(ComputerTarget.TryQualify("10.1.2.3", "corp.example", null, out _));
    }

    [Fact]
    public void UncPath_RefusesAShortNameWhenTheDomainIsUnusable()
        => Assert.Throws<InvalidOperationException>(() =>
            ComputerTarget.UncPathInDomain("pc01", "", "Users"));

    // Everything that builds a path builds it here, so the path is only as good as the name it is given.
    [Fact]
    public void AdminSharePath_RefusesAHostThatIsNotAHostName()
    {
        Assert.Equal(@"\\pc01.corp.example\C$\Users", ComputerTarget.AdminSharePath("pc01.corp.example", "Users"));
        Assert.Throws<ArgumentException>(() => ComputerTarget.AdminSharePath(@"evil\share", "Users"));
        Assert.Throws<ArgumentException>(() => ComputerTarget.AdminSharePath("10.1.2.3", "Users"));
    }

    [Fact]
    public void Qualify_UsesTheShortNameWhenTheOperatorAsksForIt()
    {
        var previous = ComputerTarget.AddressingMode;
        try
        {
            ComputerTarget.AddressingMode = ComputerTarget.Addressing.ShortName;
            Assert.Equal("pc01", ComputerTarget.Qualify("pc01", "corp.example"));
        }
        finally
        {
            ComputerTarget.AddressingMode = previous;
        }
    }

    [Fact]
    public void Qualify_CanIgnoreTheOperatorsChoiceForACallerThatTriesBothForms()
    {
        var previous = ComputerTarget.AddressingMode;
        try
        {
            ComputerTarget.AddressingMode = ComputerTarget.Addressing.ShortName;
            Assert.Equal(
                "pc01.corp.example",
                ComputerTarget.Qualify(
                    "pc01",
                    "corp.example",
                    ComputerTarget.Addressing.DomainQualified));
        }
        finally
        {
            ComputerTarget.AddressingMode = previous;
        }
    }

    [Fact]
    public void UncPath_BuildsAPathInTheAdministrativeShare()
        => Assert.Equal(
            @"\\pc01.corp.example\C$\Users\alice",
            ComputerTarget.UncPathInDomain("pc01", "corp.example", "Users", "alice"));

    [Theory]
    [InlineData("corp.example", true)]
    [InlineData("corp-share", true)]        // a single label is a legal domain name
    [InlineData("corp/share", false)]
    [InlineData("", false)]
    [InlineData(null, false)]
    public void IsValidDnsDomain_RejectsAnythingThatIsNotADomainName(string? domain, bool expected)
        => Assert.Equal(expected, ComputerTarget.IsValidDnsDomain(domain));

    // The name of this computer is the one name that is always there, so it shows whether the
    // lookup of the names works at all. The DNS domain, which is empty on a computer that is not
    // joined to a domain, could not show that.
    [Fact]
    public void QueryComputerName_ReadsTheNameOfThisComputer()
        => Assert.Equal(
            Environment.MachineName,
            ComputerTarget.QueryComputerName(ComputerTarget.ComputerNameType.NetBios),
            ignoreCase: true);

    // The environment of the user can be changed by any program that starts this one, and the
    // domain that a DHCP server hands out by anyone on the network. A name completed with either
    // would be sent to a host that somebody else chose, so the domain is only what this computer
    // knows for itself: the domain it is joined to and its own DNS suffix.
    [Fact]
    public void DnsDomain_NeverComesFromTheEnvironmentOfTheUser()
    {
        var cached = ComputerTarget.CachedDnsDomain;
        var variable = Environment.GetEnvironmentVariable("USERDNSDOMAIN");
        try
        {
            ComputerTarget.DnsDomain = string.Empty;
            Environment.SetEnvironmentVariable("USERDNSDOMAIN", "attacker.example");

            Assert.NotEqual("attacker.example", ComputerTarget.DnsDomain);
        }
        finally
        {
            Environment.SetEnvironmentVariable("USERDNSDOMAIN", variable);
            ComputerTarget.DnsDomain = cached;
        }
    }
}
