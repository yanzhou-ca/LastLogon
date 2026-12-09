using LastLogon.Core;
using Xunit;

namespace LastLogon.Tests;

// The probe qualifies the name with the DNS domain of ComputerTarget, which the tests of that type change:
// see ComputerTargetTests.
[Collection("ComputerTarget static state")]
public class TcpPortProbeTests
{
    // The name is checked before anything is connected to, so a name that cannot be addressed ends the check with
    // the reason and nothing goes out on the network.
    [Fact]
    public async Task ProbeAsync_RefusesAShortNameThatCannotBeQualified()
    {
        var cached = ComputerTarget.CachedDnsDomain;
        try
        {
            ComputerTarget.DnsDomain = "corp/share";

            await Assert.ThrowsAsync<InvalidOperationException>(
                () => TcpPortProbe.ProbeAsync("pc01", TcpPortProbe.SmbPort, CancellationToken.None));
        }
        finally
        {
            ComputerTarget.DnsDomain = cached;
        }
    }
}
