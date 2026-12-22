using System.Collections.Concurrent;
using System.Threading.Channels;
using WinPortRadar.Collectors;
using WinPortRadar.Config;
using WinPortRadar.Models;

namespace WinPortRadar.Services;

public sealed class MonitorHostedService : BackgroundService
{
    private readonly ConfigStore _configStore;
    private readonly PortTableCollector _portCollector;
    private readonly PortTrafficAggregator _aggregator;
    private readonly ILogger<MonitorHostedService> _logger;
    private readonly ConcurrentDictionary<Guid, Channel<MonitorSnapshotDto>> _subscribers = new();
    private KernelNetworkEtwEngine? _etwEngine;

    public MonitorHostedService(
        ConfigStore configStore,
        PortTableCollector portCollector,
        PortTrafficAggregator aggregator,
        ILogger<MonitorHostedService> logger)
    {
        _configStore = configStore;
        _portCollector = portCollector;
        _aggregator = aggregator;
        _logger = logger;
    }

    public (Guid Id, ChannelReader<MonitorSnapshotDto> Reader) Subscribe()
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<MonitorSnapshotDto>(new BoundedChannelOptions(2)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
            SingleWriter = false,
        });
        _subscribers[id] = channel;
        return (id, channel.Reader);
    }

    public void Unsubscribe(Guid id)
    {
        if (_subscribers.TryRemove(id, out var ch))
        {
            ch.Writer.TryComplete();
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        var cfg = _configStore.Snapshot;

        if (cfg.EnableEtw)
        {
            _etwEngine = new KernelNetworkEtwEngine(_aggregator.RecordTraffic);
            _etwEngine.Start();
            _logger.LogInformation("ETW status: {Status} - {Message}", _etwEngine.Status, _etwEngine.StatusMessage);
        }
        else
        {
            _logger.LogInformation("ETW disabled by configuration.");
        }

        // Perform initial collection immediately so first request has data
        RunSingleTick();

        var interval = TimeSpan.FromMilliseconds(Math.Clamp(cfg.SampleIntervalMs, 500, 10000));
        using var timer = new PeriodicTimer(interval);

        try
        {
            while (await timer.WaitForNextTickAsync(stoppingToken))
            {
                RunSingleTick();
            }
        }
        catch (OperationCanceledException)
        {
            // Normal shutdown
        }
        finally
        {
            _etwEngine?.Dispose();
            foreach (var (id, ch) in _subscribers)
            {
                ch.Writer.TryComplete();
                _subscribers.TryRemove(id, out _);
            }
        }
    }

    private void RunSingleTick()
    {
        try
        {
            var table = _portCollector.Collect();
            var etwStatus = _etwEngine?.Status ?? EtwStatus.Disabled;
            var etwMsg = _etwEngine?.StatusMessage ?? "ETW 已在配置中禁用";
            var snapshot = _aggregator.Tick(table, DateTimeOffset.UtcNow, etwStatus, etwMsg);

            foreach (var ch in _subscribers.Values)
            {
                ch.Writer.TryWrite(snapshot);
            }
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Port monitoring tick failed.");
        }
    }
}
