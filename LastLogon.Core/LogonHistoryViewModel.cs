using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;

namespace LastLogon.Core;

public sealed class LogonHistoryViewModel : INotifyPropertyChanged
{
    private static readonly HashSet<string> SpecialAccountDomains = new(StringComparer.OrdinalIgnoreCase)
    {
        "BUILTIN",
        "FONT DRIVER HOST",
        "IIS APPPOOL",
        "NT AUTHORITY",
        "NT SERVICE",
        "NT VIRTUAL MACHINE",
        "WINDOW MANAGER"
    };

    /// <summary>The longest time range a single scan may cover.</summary>
    public static readonly TimeSpan DefaultMaxRange = TimeSpan.FromDays(90);

    /// <summary>The largest number of events a single scan keeps.</summary>
    public const int DefaultMaxEvents = 50_000;

    private readonly ObservableCollection<LogonEventRecord> _filtered = new();
    private readonly ILogonEventScanner _scanner;
    private readonly Action<Action> _dispatch;
    private readonly TimeSpan _maxRange;
    private readonly int _maxEvents;
    private CancellationTokenSource? _cancellation;
    private int _scanGeneration;
    private string _computersText = "";
    private DateTimeOffset _startLocal;
    private DateTimeOffset _endLocal;
    private LogonEventRecord? _selectedEvent;
    private LogonAccountFilter _accountFilter;
    private LogonTypeFilter _typeFilter;
    private bool _isScanning;
    private string _statusText = "Ready";
    private bool _isTruncated;
    private ValidationIssue? _validation;
    private int _scanTotal;
    private int _scanCompleted;

    public LogonHistoryViewModel(
        ILogonEventScanner scanner,
        Action<Action>? dispatch = null,
        TimeSpan? maxRange = null,
        int maxEvents = DefaultMaxEvents)
    {
        ArgumentNullException.ThrowIfNull(scanner);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxEvents);

        _scanner = scanner;
        _dispatch = dispatch ?? (action => action());
        _maxRange = maxRange ?? DefaultMaxRange;
        _maxEvents = maxEvents;
        _endLocal = DateTimeOffset.Now;
        _startLocal = _endLocal.AddDays(-3);
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public ObservableCollection<LogonEventRecord> Events { get; } = new();
    public ObservableCollection<LogonComputerCompleted> ComputerStatuses { get; } = new();

    /// <summary>
    /// The events that pass the current filters, newest first.
    /// <para>
    /// The collection instance never changes, so the grid keeps a single item source and each
    /// new event is added to it instead of the whole list being rebuilt and re-sorted.
    /// </para>
    /// </summary>
    public IReadOnlyList<LogonEventRecord> FilteredEvents => _filtered;

    /// <summary>True when at least one event passes the current filters.</summary>
    public bool HasVisibleEvents => _filtered.Count > 0;

    /// <summary>True when the scan stopped early because it reached the event limit.</summary>
    public bool IsTruncated => _isTruncated;

    public string ComputersText
    {
        get => _computersText;
        set => Set(ref _computersText, value);
    }

    public DateTimeOffset StartLocal
    {
        get => _startLocal;
        set => Set(ref _startLocal, value);
    }

    public DateTimeOffset EndLocal
    {
        get => _endLocal;
        set => Set(ref _endLocal, value);
    }

    public LogonEventRecord? SelectedEvent
    {
        get => _selectedEvent;
        set
        {
            if (Set(ref _selectedEvent, value))
            {
                OnPropertyChanged(nameof(SelectedDetails));
            }
        }
    }

    public IReadOnlyList<KeyValuePair<string, string>> SelectedDetails
        => _selectedEvent?.Data.ToArray() ?? Array.Empty<KeyValuePair<string, string>>();

    public LogonAccountFilter AccountFilter
    {
        get => _accountFilter;
        set
        {
            if (Set(ref _accountFilter, value))
            {
                ApplyFilters();
            }
        }
    }

    public LogonTypeFilter TypeFilter
    {
        get => _typeFilter;
        set
        {
            if (Set(ref _typeFilter, value))
            {
                ApplyFilters();
            }
        }
    }

    public bool IsScanning
    {
        get => _isScanning;
        private set => Set(ref _isScanning, value);
    }

    public string StatusText
    {
        get => _statusText;
        private set => Set(ref _statusText, value);
    }

    /// <summary>
    /// The input problem that stopped the last scan from starting, or null. It belongs next to the
    /// field it names; it is deliberately not part of <see cref="StatusText"/>.
    /// </summary>
    public ValidationIssue? Validation { get => _validation; private set => Set(ref _validation, value); }

    /// <summary>How many computers the running (or last) query was asked to look at.</summary>
    public int ScanTotal { get => _scanTotal; private set => Set(ref _scanTotal, value); }

    /// <summary>How many of those computers have reported, with events or with a reason.</summary>
    public int ScanCompleted { get => _scanCompleted; private set => Set(ref _scanCompleted, value); }

    public void ClearValidation() => Validation = null;

    public void Cancel() => TryCancel(_cancellation);

    private static void TryCancel(CancellationTokenSource? source)
    {
        try
        {
            source?.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // The scan ended in the meantime.
        }
    }

    public async Task ScanAsync()
    {
        IReadOnlyList<string> computers;
        try
        {
            computers = InputParser.ParseComputers(ComputersText);
        }
        catch (FormatException ex)
        {
            ClearResults();
            Validation = new ValidationIssue(ValidationField.Computers, ex.Message);
            return;
        }

        if (computers.Count == 0)
        {
            Validation = new ValidationIssue(ValidationField.Computers, "Enter at least one computer name.");
            return;
        }

        if (StartLocal >= EndLocal)
        {
            Validation = new ValidationIssue(ValidationField.TimeRange, "Start time must be earlier than end time.");
            return;
        }

        if (EndLocal - StartLocal > _maxRange)
        {
            Validation = new ValidationIssue(
                ValidationField.TimeRange,
                $"The time range must not exceed {_maxRange.TotalDays:F0} days.");
            return;
        }

        Validation = null;

        // A scan that is still running is replaced. It is cancelled first, so that it cannot go
        // on adding events to the list that is cleared for the new scan and so that Cancel
        // reaches the scan that is current. Once replaced, a scan reports nothing any more:
        // the state belongs to the scan that is current.
        TryCancel(_cancellation);
        var generation = ++_scanGeneration;
        ClearResults();
        var cancellation = new CancellationTokenSource();
        _cancellation = cancellation;
        var cancellationToken = cancellation.Token;
        ScanTotal = computers.Count;
        ScanCompleted = 0;
        IsScanning = true;
        StatusText = Progress(0, computers.Count);

        var fromUtc = StartLocal.ToUniversalTime();
        var toUtc = EndLocal.ToUniversalTime();

        void Post(Action action) => _dispatch(() =>
        {
            if (generation == _scanGeneration) action();
        });

        try
        {
            var received = 0;
            await foreach (var update in _scanner.ScanAsync(computers, fromUtc, toUtc, cancellationToken))
            {
                if (generation != _scanGeneration) break;

                switch (update)
                {
                    case LogonEventFound found:
                        if (received >= _maxEvents)
                        {
                            // The remote log holds more events than this tool keeps. Stop reading
                            // and say so, rather than growing without bound.
                            _isTruncated = true;
                            OnPropertyChanged(nameof(IsTruncated));
                            cancellation.Cancel();
                            break;
                        }
                        received++;
                        Post(() => Insert(found.Event));
                        break;
                    case LogonComputerCompleted completed:
                        if (completed.Truncated) _isTruncated = true;
                        Post(() =>
                        {
                            ComputerStatuses.Add(completed);
                            ScanCompleted = ComputerStatuses.Count;
                            StatusText = Progress(ScanCompleted, computers.Count);
                        });
                        break;
                }
            }

            if (generation == _scanGeneration)
            {
                var successful = ComputerStatuses.Count(item => item.Status == LogonQueryStatus.Success);
                var failed = ComputerStatuses.Count - successful;
                StatusText = _isTruncated
                    ? $"Stopped at the {_maxEvents} event limit. {Plural.Count(Events.Count, "event")} collected; results are incomplete."
                    : cancellationToken.IsCancellationRequested
                        ? $"Cancelled. {Plural.Count(Events.Count, "event")}; {Plural.Count(failed, "incomplete computer")}."
                        : $"Done. {Plural.Count(Events.Count, "event")}; {successful} succeeded, {failed} failed.";
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (generation == _scanGeneration)
                StatusText = $"Cancelled. {Plural.Count(Events.Count, "event")}; {Plural.Count(ComputerStatuses.Count, "computer")} completed.";
        }
        catch (Exception ex)
        {
            if (generation == _scanGeneration)
                StatusText = "Scan failed: " + ex.Message;
        }
        finally
        {
            if (generation == _scanGeneration)
            {
                IsScanning = false;
                _cancellation = null;
            }

            // The scan has finished with its token, so its own source can go whether or not it
            // is still the current one.
            cancellation.Dispose();
        }
    }

    private static string Progress(int completed, int total)
        => $"Scanning… {completed} of {Plural.Count(total, "computer")}";

    private void ClearResults()
    {
        SelectedEvent = null;
        _isTruncated = false;
        _dispatch(() =>
        {
            Events.Clear();
            _filtered.Clear();
            ComputerStatuses.Clear();
            OnPropertyChanged(nameof(IsTruncated));
            OnPropertyChanged(nameof(HasVisibleEvents));
        });
    }

    /// <summary>Rebuilds the filtered collection after the account or logon type filter changed.</summary>
    private void ApplyFilters()
    {
        _dispatch(() =>
        {
            _filtered.Clear();
            foreach (var record in Events)
            {
                if (IsVisible(record)) _filtered.Add(record);
            }

            OnPropertyChanged(nameof(HasVisibleEvents));
        });
    }

    private void Insert(LogonEventRecord eventRecord)
    {
        Events.Insert(FindInsertionIndex(Events, eventRecord.TimeUtc), eventRecord);

        if (IsVisible(eventRecord))
        {
            _filtered.Insert(FindInsertionIndex(_filtered, eventRecord.TimeUtc), eventRecord);
            if (_filtered.Count == 1) OnPropertyChanged(nameof(HasVisibleEvents));
        }
    }

    /// <summary>
    /// Finds the position of an event in a collection that is ordered newest first. Events with
    /// the same timestamp keep the order in which they arrived.
    /// </summary>
    private static int FindInsertionIndex(IReadOnlyList<LogonEventRecord> items, DateTimeOffset timeUtc)
    {
        var low = 0;
        var high = items.Count;
        while (low < high)
        {
            var middle = low + (high - low) / 2;
            if (items[middle].TimeUtc >= timeUtc) low = middle + 1;
            else high = middle;
        }

        return low;
    }

    private bool IsVisible(LogonEventRecord eventRecord)
        => IsAccountVisible(eventRecord) && IsTypeVisible(eventRecord);

    private bool IsAccountVisible(LogonEventRecord eventRecord)
    {
        var domain = eventRecord.AccountDomain;
        var account = eventRecord.AccountName;
        var isMachineAccount = !string.IsNullOrWhiteSpace(account)
            && account.EndsWith("$", StringComparison.Ordinal);
        var computerNetBios = LocalComputerNetBiosName(eventRecord.Computer);
        var isLocalDomain = !string.IsNullOrWhiteSpace(domain)
            && domain.Equals(computerNetBios, StringComparison.OrdinalIgnoreCase);

        return AccountFilter switch
        {
            LogonAccountFilter.All => true,
            LogonAccountFilter.Local => isLocalDomain && !isMachineAccount,
            LogonAccountFilter.Domain => !string.IsNullOrWhiteSpace(domain)
                && !isLocalDomain
                && !SpecialAccountDomains.Contains(domain)
                && !isMachineAccount,
            _ => false
        };
    }

    private static string LocalComputerNetBiosName(string computer)
    {
        var dot = computer.IndexOf('.');
        var firstLabel = dot > 0 ? computer[..dot] : computer;
        return firstLabel.Length > 15 ? firstLabel[..15] : firstLabel;
    }

    private bool IsTypeVisible(LogonEventRecord eventRecord)
    {
        if (TypeFilter == LogonTypeFilter.All)
        {
            return true;
        }

        var category = eventRecord.LogonType switch
        {
            2 or 7 or 10 or 11 or 12 or 13 => LogonTypeFilter.Interactive,
            3 or 8 or 9 => LogonTypeFilter.Network,
            4 or 5 => LogonTypeFilter.Service,
            null when eventRecord.EventId is 4647 or 4800 or 4801 => LogonTypeFilter.Interactive,
            _ => LogonTypeFilter.Other
        };

        return category == TypeFilter;
    }

    private bool Set<T>(ref T field, T value, [CallerMemberName] string? propertyName = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value))
        {
            return false;
        }

        field = value;
        OnPropertyChanged(propertyName);
        return true;
    }

    private void OnPropertyChanged(string? propertyName)
        => _dispatch(() => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(propertyName)));
}
