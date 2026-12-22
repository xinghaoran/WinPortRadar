using WinPortRadar.Collectors;
using WinPortRadar.Models;
using WinPortRadar.Services;
using Xunit;

namespace WinPortRadar.Tests;

public sealed class PortTrafficAggregatorTests
{
    [Fact]
    public void ComputesRatesHistoryStatusTransitionsAndPeerDetails()
    {
        var start = new DateTimeOffset(2026, 12, 22, 8, 0, 0, TimeSpan.Zero);
        var aggregator = new PortTrafficAggregator(
            new ProcessMetadataResolver(),
            new WindowsServiceResolver(),
            new HttpSysBindingResolver(),
            ownListenPort: 19090,
            ownListenUrl: "http://0.0.0.0:19090",
            idleThresholdSeconds: 60,
            startedUtc: start);

        var table = new PortTableSnapshot
        {
            CollectedUtc = start,
            TcpListeners =
            [
                new RawEndpoint("TCP", "IPv4", "0.0.0.0", 8080, "0.0.0.0", 0, "LISTEN", Environment.ProcessId, null),
                new RawEndpoint("TCP", "IPv4", "127.0.0.1", 9090, "0.0.0.0", 0, "LISTEN", Environment.ProcessId, null),
            ],
            TcpConnections =
            [
                new RawEndpoint("TCP", "IPv4", "10.0.0.2", 8080, "10.0.0.99", 54321, "ESTABLISHED", Environment.ProcessId, null),
            ],
        };

        // Initial tick registers known listening ports
        var s0 = aggregator.Tick(table, start, EtwStatus.Running, "ok");
        Assert.Equal(2, s0.Summary.TotalPorts);
        Assert.Equal(2, s0.Summary.IdlePorts);

        // Inject inbound + outbound traffic on port 8080 at start+1s
        var trafficTime = start.AddSeconds(1);
        aggregator.RecordTraffic(new NetworkTrafficEvent("TCP", Environment.ProcessId, false, 4096, "10.0.0.99", 54321, "10.0.0.2", 8080), trafficTime);
        aggregator.RecordTraffic(new NetworkTrafficEvent("TCP", Environment.ProcessId, true, 2048, "10.0.0.2", 8080, "10.0.0.99", 54321), trafficTime);

        // Tick 1 second later
        var s1 = aggregator.Tick(table, trafficTime, EtwStatus.Running, "ok");
        var p8080 = s1.Ports.Single(p => p.LocalPort == 8080);
        var p9090 = s1.Ports.Single(p => p.LocalPort == 9090);

        Assert.Equal("active", p8080.TrafficStatus);
        Assert.Equal(4096, p8080.RxBytesPerSec);
        Assert.Equal(2048, p8080.TxBytesPerSec);
        Assert.Equal(6144, p8080.TotalBytesPerSec);
        Assert.Equal(1, p8080.ActiveConnectionCount);
        Assert.Equal("all", p8080.ExposureScope);

        Assert.Equal("idle", p9090.TrafficStatus);
        Assert.Equal("loopback", p9090.ExposureScope);

        var detail = aggregator.GetPortDetail("TCP", 8080, Environment.ProcessId);
        Assert.NotNull(detail);
        Assert.Contains(detail!.Connections, c => c.RemoteAddress == "10.0.0.99" && c.RemotePort == 54321 && c.TotalRxBytes == 4096 && c.TotalTxBytes == 2048);

        // Advance 10 seconds with no traffic -> recent
        var s2 = aggregator.Tick(table, start.AddSeconds(11), EtwStatus.Running, "ok");
        Assert.Equal("recent", s2.Ports.Single(p => p.LocalPort == 8080).TrafficStatus);

        // Advance past idleThresholdSeconds (60s) -> idle
        var s3 = aggregator.Tick(table, start.AddSeconds(75), EtwStatus.Running, "ok");
        Assert.Equal("idle", s3.Ports.Single(p => p.LocalPort == 8080).TrafficStatus);
    }

    [Fact]
    public void RingBufferCapsAtSixtyPoints()
    {
        var start = DateTimeOffset.UtcNow;
        var aggregator = new PortTrafficAggregator(
            new ProcessMetadataResolver(),
            new WindowsServiceResolver(),
            new HttpSysBindingResolver(),
            ownListenPort: 19090,
            ownListenUrl: "http://0.0.0.0:19090",
            startedUtc: start);

        var table = new PortTableSnapshot
        {
            CollectedUtc = start,
            TcpListeners = [new RawEndpoint("TCP", "IPv4", "127.0.0.1", 7001, "0.0.0.0", 0, "LISTEN", Environment.ProcessId, null)],
        };

        MonitorSnapshotDto? last = null;
        for (int i = 0; i < 65; i++)
        {
            last = aggregator.Tick(table, start.AddSeconds(i), EtwStatus.Running, "ok");
        }

        Assert.NotNull(last);
        Assert.Equal(60, last!.Ports.Single().Sparkline60s.Length);
    }
}
