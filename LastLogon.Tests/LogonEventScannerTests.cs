using System.Diagnostics.Eventing.Reader;
using LastLogon.Core;

namespace LastLogon.Tests;

public class LogonEventScannerTests
{
    [Fact]
    public async Task ScanAsync_ReportsSuccessfulEmptySeparatelyFromFailure()
    {
        var source = new DelegateSource((computer, _) => computer == "denied"
            ? Throw(new UnauthorizedAccessException())
            : Array.Empty<string>());
        var scanner = new LogonEventScanner(source);

        var updates = await CollectAsync(scanner, new[] { "empty", "denied" });

        Assert.Equal(LogonQueryStatus.Success, CompletionFor(updates, "empty").Status);
        Assert.Equal(0, CompletionFor(updates, "empty").EventCount);
        Assert.Equal(LogonQueryStatus.AccessDenied, CompletionFor(updates, "denied").Status);
    }

    [Fact]
    public async Task ScanAsync_ReportsOfflineTimeoutAndOtherErrors()
    {
        var source = new DelegateSource((computer, token) => computer switch
        {
            "directory" => Throw(new DirectoryNotFoundException()),
            "network" => Throw(new IOException()),
            "timeout" => WaitUntilCancelled(token),
            _ => Throw(new InvalidOperationException())
        });
        var scanner = new LogonEventScanner(source, perComputerTimeout: TimeSpan.FromMilliseconds(100));

        var updates = await CollectAsync(scanner, new[] { "directory", "network", "timeout", "unexpected" })
            .WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(LogonQueryStatus.Offline, CompletionFor(updates, "directory").Status);
        Assert.Equal(LogonQueryStatus.Offline, CompletionFor(updates, "network").Status);
        Assert.Equal(LogonQueryStatus.TimedOut, CompletionFor(updates, "timeout").Status);
        Assert.Equal(LogonQueryStatus.Error, CompletionFor(updates, "unexpected").Status);
    }

    [Fact]
    public async Task ScanAsync_RespectsConcurrencyLimit()
    {
        using var release = new ManualResetEventSlim();
        var twoActive = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var current = 0;
        var peak = 0;
        var source = new DelegateSource((_, token) => WaitForRelease(
            () =>
            {
                var active = Interlocked.Increment(ref current);
                int observed;
                while (active > (observed = Volatile.Read(ref peak))
                    && Interlocked.CompareExchange(ref peak, active, observed) != observed)
                {
                }

                if (active == 2)
                {
                    twoActive.TrySetResult();
                }
            },
            () => Interlocked.Decrement(ref current),
            release,
            token));
        var scanner = new LogonEventScanner(source, maxParallel: 2);
        var computers = Enumerable.Range(0, 8).Select(index => $"pc{index}").ToArray();

        var scanTask = CollectAsync(scanner, computers);
        await twoActive.Task.WaitAsync(TimeSpan.FromSeconds(5));
        release.Set();
        var updates = await scanTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(8, updates.OfType<LogonComputerCompleted>().Count());
        Assert.InRange(peak, 1, 2);
    }

    [Fact]
    public async Task ScanAsync_TimedOutReadRetainsCapacityUntilItExits()
    {
        using var releaseFirst = new ManualResetEventSlim();
        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstTimedOut = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var source = new DelegateSource((computer, _) => computer switch
        {
            "pc01" => WaitForReleaseIgnoringCancellation(() => firstStarted.TrySetResult(), releaseFirst),
            "pc02" => SignalStarted(secondStarted),
            _ => Array.Empty<string>()
        });
        var scanner = new LogonEventScanner(
            source,
            maxParallel: 1,
            perComputerTimeout: TimeSpan.FromMilliseconds(50));

        var scanTask = Task.Run(async () =>
        {
            var updates = new List<LogonScanUpdate>();
            await foreach (var update in scanner.ScanAsync(
                new[] { "pc01", "pc02" },
                DateTimeOffset.Parse("2025-03-04T00:00:00Z"),
                DateTimeOffset.Parse("2025-03-05T00:00:00Z"),
                CancellationToken.None))
            {
                updates.Add(update);
                if (update is LogonComputerCompleted
                    {
                        Computer: "pc01",
                        Status: LogonQueryStatus.TimedOut
                    })
                {
                    firstTimedOut.TrySetResult();
                }
            }

            return updates;
        });

        var secondStartedBeforeRelease = false;
        try
        {
            await firstStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
            await firstTimedOut.Task.WaitAsync(TimeSpan.FromSeconds(5));
            secondStartedBeforeRelease = await Task.WhenAny(
                secondStarted.Task,
                Task.Delay(TimeSpan.FromMilliseconds(100))) == secondStarted.Task;
        }
        finally
        {
            releaseFirst.Set();
        }

        var updates = await scanTask.WaitAsync(TimeSpan.FromSeconds(5));

        Assert.False(secondStartedBeforeRelease);
        Assert.Equal(LogonQueryStatus.TimedOut, CompletionFor(updates, "pc01").Status);
        Assert.Equal(LogonQueryStatus.Success, CompletionFor(updates, "pc02").Status);
    }

    [Fact]
    public async Task ScanAsync_Cancelled_KeepsAlreadyEmittedEvents()
    {
        using var cancellation = new CancellationTokenSource();
        var source = new DelegateSource((_, token) => YieldEventThenWait(EventXml, token));
        var scanner = new LogonEventScanner(source);
        var updates = new List<LogonScanUpdate>();

        await foreach (var update in scanner.ScanAsync(
            new[] { "pc01" },
            DateTimeOffset.Parse("2025-03-04T00:00:00Z"),
            DateTimeOffset.Parse("2025-03-05T00:00:00Z"),
            cancellation.Token))
        {
            updates.Add(update);
            if (update is LogonEventFound)
            {
                cancellation.Cancel();
            }
        }

        Assert.Contains(updates, update => update is LogonEventFound);
        Assert.DoesNotContain(
            updates.OfType<LogonComputerCompleted>(),
            completed => completed.Status == LogonQueryStatus.Success);
    }

    [Fact]
    public async Task ScanAsync_CancelledWhileQueued_ReportsEveryComputer()
    {
        using var cancellation = new CancellationTokenSource();
        var source = new DelegateSource((_, token) => YieldEventThenWait(EventXml, token));
        var scanner = new LogonEventScanner(source, maxParallel: 1);
        var updates = new List<LogonScanUpdate>();

        await foreach (var update in scanner.ScanAsync(
            new[] { "pc01", "pc02" },
            DateTimeOffset.Parse("2025-03-04T00:00:00Z"),
            DateTimeOffset.Parse("2025-03-05T00:00:00Z"),
            cancellation.Token))
        {
            updates.Add(update);
            if (update is LogonEventFound)
            {
                cancellation.Cancel();
            }
        }

        var completions = updates.OfType<LogonComputerCompleted>().ToArray();

        Assert.Equal(new[] { "pc01", "pc02" }, completions.Select(item => item.Computer).OrderBy(name => name));
        Assert.All(completions, item => Assert.Equal(LogonQueryStatus.Cancelled, item.Status));
    }

    [Fact]
    public async Task ScanAsync_StopsReadingAHostThatFloodsTheLog()
    {
        var source = new DelegateSource((_, _) => Enumerable.Range(0, 500).Select(_ => EventXml));
        var scanner = new LogonEventScanner(source, maxEventsPerComputer: 25);

        var updates = await CollectAsync(scanner, new[] { "pc01" });

        var completion = CompletionFor(updates, "pc01");
        Assert.Equal(LogonQueryStatus.Success, completion.Status);
        Assert.True(completion.Truncated);
        Assert.Equal(25, completion.EventCount);
    }

    [Fact]
    public async Task ScanAsync_KeepsReadingAfterARecordThatCannotBeParsed()
    {
        var source = new DelegateSource((_, _) => new[] { "not xml at all", EventXml, "<Event />" });
        var scanner = new LogonEventScanner(source);

        var updates = await CollectAsync(scanner, new[] { "pc01" });

        var completion = CompletionFor(updates, "pc01");
        Assert.Equal(LogonQueryStatus.Success, completion.Status);
        Assert.Equal(1, completion.EventCount);
        Assert.Contains("could not be read", completion.Message);
    }

    [Fact]
    public async Task ScanAsync_ReportsAnUnreachableHostAsOffline()
    {
        var source = new DelegateSource((_, _) => throw new EventLogException("The RPC server is unavailable.")
        {
            HResult = unchecked((int)0x800706BA)
        });
        var scanner = new LogonEventScanner(source);

        var updates = await CollectAsync(scanner, new[] { "pc01" });

        Assert.Equal(LogonQueryStatus.Offline, CompletionFor(updates, "pc01").Status);
    }

    [Fact]
    public async Task ScanAsync_ReportsAComputerThatCannotBeAddressedAndScansTheOthers()
    {
        var source = new DelegateSource((_, _) => Array.Empty<string>());
        var scanner = new LogonEventScanner(
            source,
            portProbe: (computer, _, _) => computer == "pc01"
                ? throw new InvalidOperationException("The current DNS domain could not be determined.")
                : Task.FromResult(PortProbeOutcome.Open));

        var updates = await CollectAsync(scanner, new[] { "pc01", "pc02" });

        // The port check refuses a name that cannot be addressed before anything is connected to. That is a
        // reason to show for this computer, and not a failure that ends the scan of the others.
        var refused = CompletionFor(updates, "pc01");
        Assert.Equal(LogonQueryStatus.Error, refused.Status);
        Assert.Contains("DNS domain", refused.Message);
        Assert.Equal(LogonQueryStatus.Success, CompletionFor(updates, "pc02").Status);
    }

    // The window shows this in a narrow column, so it is a short phrase and not an enum member name.
    [Theory]
    [InlineData(LogonQueryStatus.Success, "OK")]
    [InlineData(LogonQueryStatus.AccessDenied, "Access denied")]
    [InlineData(LogonQueryStatus.Offline, "Offline")]
    [InlineData(LogonQueryStatus.TimedOut, "Timed out")]
    [InlineData(LogonQueryStatus.Cancelled, "Cancelled")]
    [InlineData(LogonQueryStatus.Error, "Error")]
    public void ComputerCompleted_StatusText_SaysWhatHappenedInWords(LogonQueryStatus status, string expected)
        => Assert.Equal(expected, new LogonComputerCompleted("pc01", status, null, 0).StatusText);

    // A bare "Access denied." leaves the operator guessing which permission is missing.
    [Fact]
    public async Task ScanAsync_AccessDeniedSaysWhichPermissionIsMissing()
    {
        var source = new DelegateSource((_, _) => Throw(new UnauthorizedAccessException()));
        var scanner = new LogonEventScanner(source);

        var updates = await CollectAsync(scanner, new[] { "pc01" });

        var message = CompletionFor(updates, "pc01").Message;
        Assert.Contains("Security log", message);
        Assert.Contains("permission", message);
    }

    // "Unreachable" is usually a firewall rule and not a computer that is off, and the rule has a name.
    [Fact]
    public async Task ScanAsync_AnUnreachableHostNamesTheFirewallRuleThatIsUsuallyMissing()
    {
        var source = new DelegateSource((_, _) => throw new EventLogException("The RPC server is unavailable.")
        {
            HResult = unchecked((int)0x800706BA)
        });
        var scanner = new LogonEventScanner(source);

        var updates = await CollectAsync(scanner, new[] { "pc01" });

        Assert.Contains("Remote Event Log Management", CompletionFor(updates, "pc01").Message);
    }

    private static readonly string EventXml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
          <System>
            <EventID>4624</EventID>
            <TimeCreated SystemTime="2025-03-04T05:06:07Z" />
          </System>
          <EventData />
        </Event>
        """;

    private static async Task<List<LogonScanUpdate>> CollectAsync(
        ILogonEventScanner scanner,
        IEnumerable<string> computers)
    {
        var updates = new List<LogonScanUpdate>();
        await foreach (var update in scanner.ScanAsync(
            computers,
            DateTimeOffset.Parse("2025-03-04T00:00:00Z"),
            DateTimeOffset.Parse("2025-03-05T00:00:00Z"),
            CancellationToken.None))
        {
            updates.Add(update);
        }

        return updates;
    }

    private static LogonComputerCompleted CompletionFor(
        IEnumerable<LogonScanUpdate> updates,
        string computer)
        => updates.OfType<LogonComputerCompleted>().Single(update => update.Computer == computer);

    private static IEnumerable<string> Throw(Exception exception)
        => throw exception;

    private static IEnumerable<string> WaitUntilCancelled(CancellationToken cancellationToken)
    {
        cancellationToken.WaitHandle.WaitOne();
        cancellationToken.ThrowIfCancellationRequested();
        yield break;
    }

    private static IEnumerable<string> WaitForRelease(
        Action onStarted,
        Action onFinished,
        ManualResetEventSlim release,
        CancellationToken cancellationToken)
    {
        onStarted();
        try
        {
            release.Wait(cancellationToken);
        }
        finally
        {
            onFinished();
        }

        yield break;
    }

    private static IEnumerable<string> WaitForReleaseIgnoringCancellation(
        Action onStarted,
        ManualResetEventSlim release)
    {
        onStarted();
        release.Wait();
        yield break;
    }

    private static IEnumerable<string> SignalStarted(TaskCompletionSource started)
    {
        started.TrySetResult();
        yield break;
    }

    private static IEnumerable<string> YieldEventThenWait(
        string eventXml,
        CancellationToken cancellationToken)
    {
        yield return eventXml;
        cancellationToken.WaitHandle.WaitOne();
        cancellationToken.ThrowIfCancellationRequested();
    }

    private sealed class DelegateSource(
        Func<string, CancellationToken, IEnumerable<string>> readEventXml) : ILogonEventSource
    {
        public IEnumerable<string> ReadEventXml(
            string computer,
            DateTimeOffset fromUtc,
            DateTimeOffset toUtc,
            CancellationToken cancellationToken)
            => readEventXml(computer, cancellationToken);
    }
}
