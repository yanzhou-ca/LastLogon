using System.Net.Sockets;

namespace LastLogon.Core;

/// <summary>Result of a fast, cancellable TCP reachability check before blocking SMB/RPC calls.</summary>
public enum PortProbeOutcome
{
    /// <summary>TCP handshake succeeded; the service port is listening.</summary>
    Open,

    /// <summary>The host answered with TCP reset / connection refused; the port is closed.</summary>
    Refused,

    /// <summary>Timed out, host unreachable, or DNS resolution failed.</summary>
    Unreachable
}

/// <summary>
/// Performs a short, genuinely cancellable asynchronous TCP handshake against a remote computer's
/// SMB (445) or RPC Endpoint Mapper (135) port. Short-circuiting offline or firewalled hosts here
/// prevents uninterruptible synchronous SMB/EventLog calls from pinning concurrency slots for 20-45s.
/// </summary>
public static class TcpPortProbe
{
    public const int SmbPort = 445;
    public const int RpcPort = 135;

    public static readonly TimeSpan DefaultTimeout = TimeSpan.FromMilliseconds(1500);

    public static Task<PortProbeOutcome> ProbeAsync(string computer, int port, CancellationToken cancellationToken)
        => ProbeAsync(computer, port, DefaultTimeout, cancellationToken);

    /// <summary>
    /// Connects to <paramref name="port"/> of the computer under the name <see cref="ComputerTarget.Qualify"/>
    /// gives it. A name that cannot be connected to is refused with the exception of that method, before
    /// anything goes out on the network.
    /// </summary>
    public static async Task<PortProbeOutcome> ProbeAsync(
        string computer,
        int port,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();

        var host = ComputerTarget.Qualify(computer);
        using var timeoutSource = new CancellationTokenSource(timeout);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutSource.Token);

        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(host, port, linked.Token).ConfigureAwait(false);
            return PortProbeOutcome.Open;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return PortProbeOutcome.Unreachable;
        }
        catch (SocketException ex) when (ex.SocketErrorCode == SocketError.ConnectionRefused)
        {
            return PortProbeOutcome.Refused;
        }
        catch (Exception)
        {
            return PortProbeOutcome.Unreachable;
        }
    }
}
