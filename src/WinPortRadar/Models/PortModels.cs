namespace WinPortRadar.Models;

public sealed record WindowsServiceInfo(
    string ServiceName,
    string DisplayName,
    string StartType,
    string? BinaryPath,
    string MatchSource);

public sealed record HistoryPoint(
    long TimestampUnix,
    long RxBps,
    long TxBps);

public sealed record RemoteConnectionInfo(
    string RemoteAddress,
    int RemotePort,
    string State,
    long RxBytesPerSec,
    long TxBytesPerSec,
    long TotalRxBytes,
    long TotalTxBytes,
    DateTimeOffset? LastTrafficUtc);

public sealed class PortEntry
{
    public string Key { get; init; } = string.Empty;
    public string Protocol { get; init; } = "TCP";
    public string AddressFamily { get; init; } = "IPv4";
    public int LocalPort { get; init; }
    public List<string> BindAddresses { get; init; } = [];
    public string ExposureScope { get; init; } = "loopback";
    public string State { get; init; } = "LISTEN";

    public int Pid { get; init; }
    public string ProcessName { get; init; } = string.Empty;
    public string AppSummary { get; init; } = string.Empty;
    public string? ExecutablePath { get; init; }
    public string? CommandLine { get; init; }
    public int? ParentPid { get; init; }
    public string? ParentProcessName { get; init; }
    public DateTimeOffset? ProcessStartTimeUtc { get; init; }
    public long WorkingSetBytes { get; init; }
    public bool IsSelf { get; init; }

    public List<WindowsServiceInfo> Services { get; init; } = [];
    public List<string> HttpSysBindings { get; init; } = [];

    public string TrafficStatus { get; init; } = "idle";
    public long RxBytesPerSec { get; init; }
    public long TxBytesPerSec { get; init; }
    public long TotalBytesPerSec { get; init; }
    public long RxPacketsPerSec { get; init; }
    public long TxPacketsPerSec { get; init; }
    public long TotalRxBytes { get; init; }
    public long TotalTxBytes { get; init; }
    public long TotalPackets { get; init; }
    public DateTimeOffset? LastTrafficUtc { get; init; }
    public long IdleSeconds { get; init; }

    public int ActiveConnectionCount { get; init; }
    public Dictionary<string, int> ConnectionStateCounts { get; init; } = [];
    public long[] Sparkline60s { get; init; } = [];
}

public sealed class PortDetailDto
{
    public required PortEntry Port { get; init; }
    public required List<HistoryPoint> History60s { get; init; }
    public required List<RemoteConnectionInfo> Connections { get; init; }
}

public sealed class MonitorSummaryDto
{
    public int TotalPorts { get; init; }
    public int TcpPorts { get; init; }
    public int UdpPorts { get; init; }
    public int ActiveTrafficPorts { get; init; }
    public int RecentTrafficPorts { get; init; }
    public int IdlePorts { get; init; }
    public int TotalConnections { get; init; }
    public long TotalRxBytesPerSec { get; init; }
    public long TotalTxBytesPerSec { get; init; }
}

public sealed class MonitorSnapshotDto
{
    public DateTimeOffset TimestampUtc { get; init; }
    public string HostName { get; init; } = string.Empty;
    public string OsVersion { get; init; } = string.Empty;
    public string RunMode { get; init; } = "Console";
    public bool IsAdmin { get; init; }
    public string EtwStatus { get; init; } = "Disabled";
    public string EtwMessage { get; init; } = string.Empty;
    public DateTimeOffset MonitorStartedUtc { get; init; }
    public long UptimeSeconds { get; init; }
    public string OwnListenUrl { get; init; } = string.Empty;
    public int IdleThresholdSeconds { get; init; }
    public MonitorSummaryDto Summary { get; init; } = new();
    public List<PortEntry> Ports { get; init; } = [];
}

public readonly record struct NetworkTrafficEvent(
    string Protocol,
    int Pid,
    bool IsSend,
    int ByteCount,
    string SrcIp,
    int SrcPort,
    string DstIp,
    int DstPort);

public readonly record struct RawEndpoint(
    string Protocol,
    string AddressFamily,
    string LocalAddress,
    int LocalPort,
    string RemoteAddress,
    int RemotePort,
    string State,
    int Pid,
    string? OwnerModuleName);

public sealed class PortTableSnapshot
{
    public DateTimeOffset CollectedUtc { get; init; }
    public List<RawEndpoint> TcpListeners { get; init; } = [];
    public List<RawEndpoint> UdpBindings { get; init; } = [];
    public List<RawEndpoint> TcpConnections { get; init; } = [];
}

public enum EtwStatus
{
    Disabled,
    Running,
    AccessDenied,
    Error,
}
