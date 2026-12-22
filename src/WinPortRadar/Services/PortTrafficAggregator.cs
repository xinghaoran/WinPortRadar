using System.Collections.Concurrent;
using System.Security.Principal;
using Microsoft.Extensions.Hosting.WindowsServices;
using WinPortRadar.Collectors;
using WinPortRadar.Models;

namespace WinPortRadar.Services;

public sealed class PortTrafficAggregator
{
    private const int HistoryLength = 60;
    private const int MaxPeersPerPort = 100;
    private static readonly TimeSpan ActiveWindow = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan PeerRetention = TimeSpan.FromMinutes(5);

    private readonly record struct PortKey(string Protocol, int LocalPort, int Pid)
    {
        public string ToWireKey() => $"{Protocol}:{LocalPort}:{Pid}";
    }

    private readonly record struct PeerKey(string RemoteAddress, int RemotePort);

    private sealed class PeerCounter
    {
        public long IntervalRxBytes;
        public long IntervalTxBytes;
        public long TotalRxBytes;
        public long TotalTxBytes;
        public long LastRxBps;
        public long LastTxBps;
        public long LastTrafficTicks; // DateTimeOffset.UtcTicks
    }

    private sealed class PortCounter
    {
        public long IntervalRxBytes;
        public long IntervalTxBytes;
        public long IntervalRxPackets;
        public long IntervalTxPackets;
        public long TotalRxBytes;
        public long TotalTxBytes;
        public long TotalPackets;
        public long LastTrafficTicks; // 0 = never
        public readonly object HistoryLock = new();
        public readonly Queue<HistoryPoint> History = new(HistoryLength + 1);
        public readonly ConcurrentDictionary<PeerKey, PeerCounter> Peers = new();
    }

    private readonly ProcessMetadataResolver _processResolver;
    private readonly WindowsServiceResolver _serviceResolver;
    private readonly HttpSysBindingResolver _httpSysResolver;
    private readonly int _ownPid;
    private readonly int _ownListenPort;
    private readonly string _ownListenUrl;
    private readonly int _idleThresholdSeconds;
    private readonly DateTimeOffset _monitorStartedUtc;
    private readonly string _runMode;
    private readonly bool _isAdmin;

    private readonly ConcurrentDictionary<PortKey, PortCounter> _counters = new();
    private HashSet<PortKey> _knownPorts = [];
    private DateTimeOffset _lastTickUtc;
    private volatile MonitorSnapshotDto _latestSnapshot;
    private Dictionary<PortKey, List<RawEndpoint>> _latestConnectionsByPort = [];

    public PortTrafficAggregator(
        ProcessMetadataResolver processResolver,
        WindowsServiceResolver serviceResolver,
        HttpSysBindingResolver httpSysResolver,
        int ownListenPort,
        string ownListenUrl,
        int idleThresholdSeconds = 300,
        DateTimeOffset? startedUtc = null)
    {
        _processResolver = processResolver;
        _serviceResolver = serviceResolver;
        _httpSysResolver = httpSysResolver;
        _ownPid = Environment.ProcessId;
        _ownListenPort = ownListenPort;
        _ownListenUrl = ownListenUrl;
        _idleThresholdSeconds = Math.Max(10, idleThresholdSeconds);
        _monitorStartedUtc = startedUtc ?? DateTimeOffset.UtcNow;
        _lastTickUtc = _monitorStartedUtc;
        _runMode = WindowsServiceHelpers.IsWindowsService() ? "WindowsService" : "Console";
        _isAdmin = CheckIsAdmin();

        _latestSnapshot = new MonitorSnapshotDto
        {
            TimestampUtc = _monitorStartedUtc,
            HostName = Environment.MachineName,
            OsVersion = Environment.OSVersion.VersionString,
            RunMode = _runMode,
            IsAdmin = _isAdmin,
            EtwStatus = EtwStatus.Disabled.ToString(),
            EtwMessage = "正在初始化...",
            MonitorStartedUtc = _monitorStartedUtc,
            UptimeSeconds = 0,
            OwnListenUrl = _ownListenUrl,
            IdleThresholdSeconds = _idleThresholdSeconds,
        };
    }

    public MonitorSnapshotDto LatestSnapshot => _latestSnapshot;

    public void RecordTraffic(NetworkTrafficEvent evt) => RecordTraffic(evt, DateTimeOffset.UtcNow);

    public void RecordTraffic(NetworkTrafficEvent evt, DateTimeOffset timestampUtc)
    {
        if (evt.ByteCount <= 0) return;

        var known = Volatile.Read(ref _knownPorts);

        // Primary orientation: Send -> local=sport, remote=dport; Recv -> local=dport, remote=sport
        int localPort = evt.IsSend ? evt.SrcPort : evt.DstPort;
        int remotePort = evt.IsSend ? evt.DstPort : evt.SrcPort;
        string remoteIp = evt.IsSend ? evt.DstIp : evt.SrcIp;

        var key = new PortKey(evt.Protocol, localPort, evt.Pid);

        // For loopback or reverse-oriented kernel events, fall back if the opposite port matches a known listening port
        if (!known.Contains(key))
        {
            var altKey = new PortKey(evt.Protocol, remotePort, evt.Pid);
            if (known.Contains(altKey))
            {
                key = altKey;
                int tmp = localPort;
                localPort = remotePort;
                remotePort = tmp;
                remoteIp = evt.IsSend ? evt.SrcIp : evt.DstIp;
            }
        }

        var counter = _counters.GetOrAdd(key, _ => new PortCounter());
        long nowTicks = timestampUtc.UtcTicks;

        if (evt.IsSend)
        {
            Interlocked.Add(ref counter.IntervalTxBytes, evt.ByteCount);
            Interlocked.Increment(ref counter.IntervalTxPackets);
            Interlocked.Add(ref counter.TotalTxBytes, evt.ByteCount);
        }
        else
        {
            Interlocked.Add(ref counter.IntervalRxBytes, evt.ByteCount);
            Interlocked.Increment(ref counter.IntervalRxPackets);
            Interlocked.Add(ref counter.TotalRxBytes, evt.ByteCount);
        }

        Interlocked.Increment(ref counter.TotalPackets);
        Interlocked.Exchange(ref counter.LastTrafficTicks, nowTicks);

        if (!string.IsNullOrEmpty(remoteIp) && remotePort >= 0)
        {
            var peerKey = new PeerKey(remoteIp, remotePort);
            if (counter.Peers.TryGetValue(peerKey, out var peer) || counter.Peers.Count < MaxPeersPerPort)
            {
                peer ??= counter.Peers.GetOrAdd(peerKey, _ => new PeerCounter());
                if (evt.IsSend)
                {
                    Interlocked.Add(ref peer.IntervalTxBytes, evt.ByteCount);
                    Interlocked.Add(ref peer.TotalTxBytes, evt.ByteCount);
                }
                else
                {
                    Interlocked.Add(ref peer.IntervalRxBytes, evt.ByteCount);
                    Interlocked.Add(ref peer.TotalRxBytes, evt.ByteCount);
                }
                Interlocked.Exchange(ref peer.LastTrafficTicks, nowTicks);
            }
        }
    }

    public MonitorSnapshotDto Tick(
        PortTableSnapshot table,
        DateTimeOffset nowUtc,
        EtwStatus etwStatus,
        string etwMessage)
    {
        double elapsedSec = (nowUtc - _lastTickUtc).TotalSeconds;
        if (elapsedSec < 0.2) elapsedSec = 1.0;
        _lastTickUtc = nowUtc;

        // Group listening TCP and bound UDP endpoints by (Protocol, LocalPort, Pid)
        var grouped = new Dictionary<PortKey, List<RawEndpoint>>();
        bool hasSystemPorts = false;

        foreach (var ep in table.TcpListeners)
        {
            if (ep.Pid == 4) hasSystemPorts = true;
            var key = new PortKey("TCP", ep.LocalPort, ep.Pid);
            if (!grouped.TryGetValue(key, out var list))
            {
                list = [];
                grouped[key] = list;
            }
            list.Add(ep);
        }

        foreach (var ep in table.UdpBindings)
        {
            if (ep.Pid == 4) hasSystemPorts = true;
            var key = new PortKey("UDP", ep.LocalPort, ep.Pid);
            if (!grouped.TryGetValue(key, out var list))
            {
                list = [];
                grouped[key] = list;
            }
            list.Add(ep);
        }

        _httpSysResolver.TriggerRefreshIfNeeded(hasSystemPorts);

        // Index active TCP connections by (Protocol, LocalPort, Pid)
        var connsByPort = new Dictionary<PortKey, List<RawEndpoint>>();
        foreach (var conn in table.TcpConnections)
        {
            var key = new PortKey("TCP", conn.LocalPort, conn.Pid);
            if (!connsByPort.TryGetValue(key, out var list))
            {
                list = [];
                connsByPort[key] = list;
            }
            list.Add(conn);
        }

        // Update known listening ports atomically for ETW orientation matching
        Volatile.Write(ref _knownPorts, [.. grouped.Keys]);
        Volatile.Write(ref _latestConnectionsByPort, connsByPort);

        var entries = new List<PortEntry>(grouped.Count);
        int tcpCount = 0;
        int udpCount = 0;
        int activeCount = 0;
        int recentCount = 0;
        int idleCount = 0;
        int totalConnections = 0;
        long totalRxBps = 0;
        long totalTxBps = 0;
        long nowUnix = nowUtc.ToUnixTimeSeconds();

        foreach (var (key, endpoints) in grouped)
        {
            if (key.Protocol == "TCP") tcpCount++; else udpCount++;

            var bindAddrs = endpoints
                .Select(e => e.LocalAddress)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(a => a, StringComparer.OrdinalIgnoreCase)
                .ToList();

            bool hasV4 = endpoints.Any(e => e.AddressFamily == "IPv4");
            bool hasV6 = endpoints.Any(e => e.AddressFamily == "IPv6");
            string family = hasV4 && hasV6 ? "IPv4/IPv6" : (hasV6 ? "IPv6" : "IPv4");

            string exposure = ComputeExposureScope(bindAddrs);
            string state = key.Protocol == "TCP" ? "LISTEN" : "BOUND";

            string? ownerModule = endpoints.Select(e => e.OwnerModuleName).FirstOrDefault(s => !string.IsNullOrWhiteSpace(s));
            var procMeta = _processResolver.Resolve(key.Pid);
            var services = _serviceResolver.ResolveServices(
                key.Pid,
                ownerModule,
                p => p == key.Pid ? procMeta.ParentPid : _processResolver.Resolve(p).ParentPid);

            string? parentName = procMeta.ParentPid is > 0
                ? _processResolver.GetProcessNameFast(procMeta.ParentPid.Value)
                : null;

            List<string> httpBindings = key.Pid == 4 ? _httpSysResolver.GetBindings(key.LocalPort) : [];

            var counter = _counters.GetOrAdd(key, _ => new PortCounter());
            long intRx = Interlocked.Exchange(ref counter.IntervalRxBytes, 0);
            long intTx = Interlocked.Exchange(ref counter.IntervalTxBytes, 0);
            long intRxPkts = Interlocked.Exchange(ref counter.IntervalRxPackets, 0);
            long intTxPkts = Interlocked.Exchange(ref counter.IntervalTxPackets, 0);

            long rxBps = (long)Math.Round(intRx / elapsedSec);
            long txBps = (long)Math.Round(intTx / elapsedSec);
            long totalBps = rxBps + txBps;
            long rxPps = (long)Math.Round(intRxPkts / elapsedSec);
            long txPps = (long)Math.Round(intTxPkts / elapsedSec);

            long totRx = Interlocked.Read(ref counter.TotalRxBytes);
            long totTx = Interlocked.Read(ref counter.TotalTxBytes);
            long totPkts = Interlocked.Read(ref counter.TotalPackets);
            long lastTicks = Interlocked.Read(ref counter.LastTrafficTicks);
            DateTimeOffset? lastTrafficUtc = lastTicks > 0 ? new DateTimeOffset(lastTicks, TimeSpan.Zero) : null;

            string trafficStatus;
            long idleSeconds;
            if (totalBps > 0 || (lastTrafficUtc.HasValue && (nowUtc - lastTrafficUtc.Value) <= ActiveWindow))
            {
                trafficStatus = "active";
                idleSeconds = 0;
                activeCount++;
            }
            else if (lastTrafficUtc.HasValue && (nowUtc - lastTrafficUtc.Value).TotalSeconds <= _idleThresholdSeconds)
            {
                trafficStatus = "recent";
                idleSeconds = (long)Math.Max(0, (nowUtc - lastTrafficUtc.Value).TotalSeconds);
                recentCount++;
            }
            else
            {
                trafficStatus = "idle";
                var baseline = lastTrafficUtc ?? _monitorStartedUtc;
                idleSeconds = (long)Math.Max(0, (nowUtc - baseline).TotalSeconds);
                idleCount++;
            }

            // Update per-peer rates and prune old peers
            foreach (var (peerKey, peer) in counter.Peers)
            {
                long pRx = Interlocked.Exchange(ref peer.IntervalRxBytes, 0);
                long pTx = Interlocked.Exchange(ref peer.IntervalTxBytes, 0);
                Interlocked.Exchange(ref peer.LastRxBps, (long)Math.Round(pRx / elapsedSec));
                Interlocked.Exchange(ref peer.LastTxBps, (long)Math.Round(pTx / elapsedSec));

                long pLast = Interlocked.Read(ref peer.LastTrafficTicks);
                if (pLast > 0 && nowUtc - new DateTimeOffset(pLast, TimeSpan.Zero) > PeerRetention && pRx == 0 && pTx == 0)
                {
                    counter.Peers.TryRemove(peerKey, out _);
                }
            }

            long[] sparkline;
            lock (counter.HistoryLock)
            {
                counter.History.Enqueue(new HistoryPoint(nowUnix, rxBps, txBps));
                while (counter.History.Count > HistoryLength)
                {
                    counter.History.Dequeue();
                }
                sparkline = counter.History.Select(h => h.RxBps + h.TxBps).ToArray();
            }

            int activeConns = 0;
            var stateCounts = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
            if (connsByPort.TryGetValue(key, out var connList))
            {
                foreach (var c in connList)
                {
                    stateCounts[c.State] = stateCounts.TryGetValue(c.State, out int cur) ? cur + 1 : 1;
                    if (c.State == "ESTABLISHED") activeConns++;
                }
            }

            totalConnections += activeConns;
            totalRxBps += rxBps;
            totalTxBps += txBps;

            bool isSelf = key.Pid == _ownPid && key.LocalPort == _ownListenPort && key.Protocol == "TCP";

            entries.Add(new PortEntry
            {
                Key = key.ToWireKey(),
                Protocol = key.Protocol,
                AddressFamily = family,
                LocalPort = key.LocalPort,
                BindAddresses = bindAddrs,
                ExposureScope = exposure,
                State = state,
                Pid = key.Pid,
                ProcessName = procMeta.ProcessName,
                AppSummary = procMeta.AppSummary,
                ExecutablePath = procMeta.ExecutablePath,
                CommandLine = procMeta.CommandLine,
                ParentPid = procMeta.ParentPid,
                ParentProcessName = parentName,
                ProcessStartTimeUtc = procMeta.StartTimeUtc,
                WorkingSetBytes = procMeta.WorkingSetBytes,
                IsSelf = isSelf,
                Services = services,
                HttpSysBindings = httpBindings,
                TrafficStatus = trafficStatus,
                RxBytesPerSec = rxBps,
                TxBytesPerSec = txBps,
                TotalBytesPerSec = totalBps,
                RxPacketsPerSec = rxPps,
                TxPacketsPerSec = txPps,
                TotalRxBytes = totRx,
                TotalTxBytes = totTx,
                TotalPackets = totPkts,
                LastTrafficUtc = lastTrafficUtc,
                IdleSeconds = idleSeconds,
                ActiveConnectionCount = activeConns,
                ConnectionStateCounts = stateCounts,
                Sparkline60s = sparkline,
            });
        }

        // Remove stale counters for closed ports that have no recent traffic
        foreach (var (k, c) in _counters)
        {
            if (grouped.ContainsKey(k)) continue;
            long last = Interlocked.Read(ref c.LastTrafficTicks);
            if (last == 0 || (nowUtc - new DateTimeOffset(last, TimeSpan.Zero)).TotalMinutes > 2)
            {
                _counters.TryRemove(k, out _);
            }
        }

        entries.Sort((a, b) =>
        {
            int cmp = b.TotalBytesPerSec.CompareTo(a.TotalBytesPerSec);
            if (cmp != 0) return cmp;
            cmp = TrafficStatusRank(a.TrafficStatus).CompareTo(TrafficStatusRank(b.TrafficStatus));
            if (cmp != 0) return cmp;
            cmp = a.LocalPort.CompareTo(b.LocalPort);
            if (cmp != 0) return cmp;
            return string.Compare(a.Protocol, b.Protocol, StringComparison.Ordinal);
        });

        var snapshot = new MonitorSnapshotDto
        {
            TimestampUtc = nowUtc,
            HostName = Environment.MachineName,
            OsVersion = Environment.OSVersion.VersionString,
            RunMode = _runMode,
            IsAdmin = _isAdmin,
            EtwStatus = etwStatus.ToString(),
            EtwMessage = etwMessage,
            MonitorStartedUtc = _monitorStartedUtc,
            UptimeSeconds = (long)Math.Max(0, (nowUtc - _monitorStartedUtc).TotalSeconds),
            OwnListenUrl = _ownListenUrl,
            IdleThresholdSeconds = _idleThresholdSeconds,
            Summary = new MonitorSummaryDto
            {
                TotalPorts = entries.Count,
                TcpPorts = tcpCount,
                UdpPorts = udpCount,
                ActiveTrafficPorts = activeCount,
                RecentTrafficPorts = recentCount,
                IdlePorts = idleCount,
                TotalConnections = totalConnections,
                TotalRxBytesPerSec = totalRxBps,
                TotalTxBytesPerSec = totalTxBps,
            },
            Ports = entries,
        };

        _latestSnapshot = snapshot;
        return snapshot;
    }

    public PortDetailDto? GetPortDetail(string protocol, int port, int pid)
    {
        string proto = protocol.ToUpperInvariant();
        var key = new PortKey(proto, port, pid);
        var entry = _latestSnapshot.Ports.FirstOrDefault(p =>
            string.Equals(p.Protocol, proto, StringComparison.OrdinalIgnoreCase) &&
            p.LocalPort == port &&
            p.Pid == pid);

        if (entry is null) return null;

        List<HistoryPoint> history = [];
        var peers = new Dictionary<PeerKey, RemoteConnectionInfo>();

        if (_counters.TryGetValue(key, out var counter))
        {
            lock (counter.HistoryLock)
            {
                history = [.. counter.History];
            }

            foreach (var (pk, pc) in counter.Peers)
            {
                long lastTicks = Interlocked.Read(ref pc.LastTrafficTicks);
                peers[pk] = new RemoteConnectionInfo(
                    RemoteAddress: pk.RemoteAddress,
                    RemotePort: pk.RemotePort,
                    State: proto == "UDP" ? "UDP_PEER" : "TRAFFIC",
                    RxBytesPerSec: Interlocked.Read(ref pc.LastRxBps),
                    TxBytesPerSec: Interlocked.Read(ref pc.LastTxBps),
                    TotalRxBytes: Interlocked.Read(ref pc.TotalRxBytes),
                    TotalTxBytes: Interlocked.Read(ref pc.TotalTxBytes),
                    LastTrafficUtc: lastTicks > 0 ? new DateTimeOffset(lastTicks, TimeSpan.Zero) : null);
            }
        }

        var connsByPort = Volatile.Read(ref _latestConnectionsByPort);
        if (connsByPort.TryGetValue(key, out var rawConns))
        {
            foreach (var rc in rawConns)
            {
                var pk = new PeerKey(rc.RemoteAddress, rc.RemotePort);
                if (peers.TryGetValue(pk, out var existing))
                {
                    peers[pk] = existing with { State = rc.State };
                }
                else
                {
                    peers[pk] = new RemoteConnectionInfo(
                        rc.RemoteAddress, rc.RemotePort, rc.State, 0, 0, 0, 0, null);
                }
            }
        }

        var orderedConnections = peers.Values
            .OrderByDescending(c => c.RxBytesPerSec + c.TxBytesPerSec)
            .ThenByDescending(c => c.TotalRxBytes + c.TotalTxBytes)
            .ThenBy(c => c.State == "ESTABLISHED" ? 0 : 1)
            .Take(200)
            .ToList();

        return new PortDetailDto
        {
            Port = entry,
            History60s = history,
            Connections = orderedConnections,
        };
    }

    private static int TrafficStatusRank(string status) => status switch
    {
        "active" => 0,
        "recent" => 1,
        _ => 2,
    };

    private static string ComputeExposureScope(List<string> bindAddresses)
    {
        if (bindAddresses.Any(a => a is "0.0.0.0" or "::" or "*"))
        {
            return "all";
        }
        if (bindAddresses.All(a => a is "127.0.0.1" or "::1" || a.StartsWith("127.", StringComparison.Ordinal)))
        {
            return "loopback";
        }
        return "interface";
    }

    private static bool CheckIsAdmin()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }
}
