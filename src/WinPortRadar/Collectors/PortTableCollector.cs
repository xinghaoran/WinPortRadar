using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using WinPortRadar.Models;
using WinPortRadar.Native;

namespace WinPortRadar.Collectors;

public sealed class PortTableCollector
{
    private readonly ConcurrentDictionary<(int Pid, ulong Tag), string> _ownerModuleCache = new();
    private DateTimeOffset _lastCachePruneUtc = DateTimeOffset.UtcNow;

    public PortTableSnapshot Collect()
    {
        var snapshot = new PortTableSnapshot
        {
            CollectedUtc = DateTimeOffset.UtcNow,
        };

        CollectTcpTable(IpHelperNative.AF_INET, snapshot);
        CollectTcpTable(IpHelperNative.AF_INET6, snapshot);
        CollectUdpTable(IpHelperNative.AF_INET, snapshot);
        CollectUdpTable(IpHelperNative.AF_INET6, snapshot);

        if (snapshot.CollectedUtc - _lastCachePruneUtc > TimeSpan.FromMinutes(5))
        {
            _lastCachePruneUtc = snapshot.CollectedUtc;
            if (_ownerModuleCache.Count > 4096)
            {
                _ownerModuleCache.Clear();
            }
        }

        return snapshot;
    }

    private unsafe void CollectTcpTable(int addressFamily, PortTableSnapshot snapshot)
    {
        int size = 0;
        uint res = IpHelperNative.GetExtendedTcpTable(
            IntPtr.Zero, ref size, false, addressFamily, IpHelperNative.TCP_TABLE_OWNER_MODULE_ALL, 0);

        if (res != IpHelperNative.ERROR_INSUFFICIENT_BUFFER && res != IpHelperNative.NO_ERROR)
            return;

        size = Math.Max(size + 4096, 8192);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                res = IpHelperNative.GetExtendedTcpTable(
                    buffer, ref size, false, addressFamily, IpHelperNative.TCP_TABLE_OWNER_MODULE_ALL, 0);
                if (res == IpHelperNative.NO_ERROR) break;
                if (res == IpHelperNative.ERROR_INSUFFICIENT_BUFFER)
                {
                    Marshal.FreeHGlobal(buffer);
                    size += 4096;
                    buffer = Marshal.AllocHGlobal(size);
                    continue;
                }
                return;
            }

            if (res != IpHelperNative.NO_ERROR) return;

            int numEntries = Marshal.ReadInt32(buffer);
            // MIB_TCPTABLE_OWNER_MODULE has 4 bytes alignment padding after dwNumEntries on x64
            IntPtr rowPtr = buffer + 8;

            if (addressFamily == IpHelperNative.AF_INET)
            {
                int rowSize = sizeof(IpHelperNative.MIB_TCPROW_OWNER_MODULE);
                for (int i = 0; i < numEntries; i++)
                {
                    var row = *(IpHelperNative.MIB_TCPROW_OWNER_MODULE*)(rowPtr + i * rowSize);
                    int pid = (int)row.dwOwningPid;
                    int localPort = IpHelperNative.ConvertPort(row.dwLocalPort);
                    int remotePort = IpHelperNative.ConvertPort(row.dwRemotePort);
                    string localIp = new IPAddress(row.dwLocalAddr).ToString();
                    string remoteIp = new IPAddress(row.dwRemoteAddr).ToString();
                    string state = IpHelperNative.TcpStateToString(row.dwState);

                    if (row.dwState == IpHelperNative.MIB_TCP_STATE_LISTEN)
                    {
                        string? owner = ResolveTcpOwner(ref row);
                        snapshot.TcpListeners.Add(new RawEndpoint("TCP", "IPv4", localIp, localPort, remoteIp, 0, state, pid, owner));
                    }
                    else if (row.dwState != IpHelperNative.MIB_TCP_STATE_CLOSED && row.dwState != IpHelperNative.MIB_TCP_STATE_DELETE_TCB)
                    {
                        snapshot.TcpConnections.Add(new RawEndpoint("TCP", "IPv4", localIp, localPort, remoteIp, remotePort, state, pid, null));
                    }
                }
            }
            else
            {
                int rowSize = sizeof(IpHelperNative.MIB_TCP6ROW_OWNER_MODULE);
                Span<byte> addrBytes = stackalloc byte[16];
                for (int i = 0; i < numEntries; i++)
                {
                    var row = *(IpHelperNative.MIB_TCP6ROW_OWNER_MODULE*)(rowPtr + i * rowSize);
                    int pid = (int)row.dwOwningPid;
                    int localPort = IpHelperNative.ConvertPort(row.dwLocalPort);
                    int remotePort = IpHelperNative.ConvertPort(row.dwRemotePort);
                    string localIp = ReadIpv6(row.ucLocalAddr, addrBytes);
                    string remoteIp = ReadIpv6(row.ucRemoteAddr, addrBytes);
                    string state = IpHelperNative.TcpStateToString(row.dwState);

                    if (row.dwState == IpHelperNative.MIB_TCP_STATE_LISTEN)
                    {
                        string? owner = ResolveTcp6Owner(ref row);
                        snapshot.TcpListeners.Add(new RawEndpoint("TCP", "IPv6", localIp, localPort, remoteIp, 0, state, pid, owner));
                    }
                    else if (row.dwState != IpHelperNative.MIB_TCP_STATE_CLOSED && row.dwState != IpHelperNative.MIB_TCP_STATE_DELETE_TCB)
                    {
                        snapshot.TcpConnections.Add(new RawEndpoint("TCP", "IPv6", localIp, localPort, remoteIp, remotePort, state, pid, null));
                    }
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private unsafe void CollectUdpTable(int addressFamily, PortTableSnapshot snapshot)
    {
        int size = 0;
        uint res = IpHelperNative.GetExtendedUdpTable(
            IntPtr.Zero, ref size, false, addressFamily, IpHelperNative.UDP_TABLE_OWNER_MODULE, 0);

        if (res != IpHelperNative.ERROR_INSUFFICIENT_BUFFER && res != IpHelperNative.NO_ERROR)
            return;

        size = Math.Max(size + 4096, 8192);
        IntPtr buffer = Marshal.AllocHGlobal(size);
        try
        {
            for (int attempt = 0; attempt < 3; attempt++)
            {
                res = IpHelperNative.GetExtendedUdpTable(
                    buffer, ref size, false, addressFamily, IpHelperNative.UDP_TABLE_OWNER_MODULE, 0);
                if (res == IpHelperNative.NO_ERROR) break;
                if (res == IpHelperNative.ERROR_INSUFFICIENT_BUFFER)
                {
                    Marshal.FreeHGlobal(buffer);
                    size += 4096;
                    buffer = Marshal.AllocHGlobal(size);
                    continue;
                }
                return;
            }

            if (res != IpHelperNative.NO_ERROR) return;

            int numEntries = Marshal.ReadInt32(buffer);
            IntPtr rowPtr = buffer + 8;

            if (addressFamily == IpHelperNative.AF_INET)
            {
                int rowSize = sizeof(IpHelperNative.MIB_UDPROW_OWNER_MODULE);
                for (int i = 0; i < numEntries; i++)
                {
                    var row = *(IpHelperNative.MIB_UDPROW_OWNER_MODULE*)(rowPtr + i * rowSize);
                    int pid = (int)row.dwOwningPid;
                    int localPort = IpHelperNative.ConvertPort(row.dwLocalPort);
                    string localIp = new IPAddress(row.dwLocalAddr).ToString();
                    string? owner = ResolveUdpOwner(ref row);
                    snapshot.UdpBindings.Add(new RawEndpoint("UDP", "IPv4", localIp, localPort, "*", 0, "BOUND", pid, owner));
                }
            }
            else
            {
                int rowSize = sizeof(IpHelperNative.MIB_UDP6ROW_OWNER_MODULE);
                Span<byte> addrBytes = stackalloc byte[16];
                for (int i = 0; i < numEntries; i++)
                {
                    var row = *(IpHelperNative.MIB_UDP6ROW_OWNER_MODULE*)(rowPtr + i * rowSize);
                    int pid = (int)row.dwOwningPid;
                    int localPort = IpHelperNative.ConvertPort(row.dwLocalPort);
                    string localIp = ReadIpv6(row.ucLocalAddr, addrBytes);
                    string? owner = ResolveUdp6Owner(ref row);
                    snapshot.UdpBindings.Add(new RawEndpoint("UDP", "IPv6", localIp, localPort, "*", 0, "BOUND", pid, owner));
                }
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private unsafe string? ResolveTcpOwner(ref IpHelperNative.MIB_TCPROW_OWNER_MODULE row)
    {
        ulong tag = row.OwningModuleInfo[0];
        if (tag == 0) return null;
        int pid = (int)row.dwOwningPid;
        if (_ownerModuleCache.TryGetValue((pid, tag), out var cached)) return cached;

        int size = 1024;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            uint res = IpHelperNative.GetOwnerModuleFromTcpEntry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            if (res == IpHelperNative.ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(size);
                res = IpHelperNative.GetOwnerModuleFromTcpEntry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            }
            if (res != IpHelperNative.NO_ERROR) return null;
            string? name = ExtractOwnerModuleName(buf);
            if (!string.IsNullOrEmpty(name)) _ownerModuleCache[(pid, tag)] = name;
            return name;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private unsafe string? ResolveTcp6Owner(ref IpHelperNative.MIB_TCP6ROW_OWNER_MODULE row)
    {
        ulong tag = row.OwningModuleInfo[0];
        if (tag == 0) return null;
        int pid = (int)row.dwOwningPid;
        if (_ownerModuleCache.TryGetValue((pid, tag), out var cached)) return cached;

        int size = 1024;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            uint res = IpHelperNative.GetOwnerModuleFromTcp6Entry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            if (res == IpHelperNative.ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(size);
                res = IpHelperNative.GetOwnerModuleFromTcp6Entry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            }
            if (res != IpHelperNative.NO_ERROR) return null;
            string? name = ExtractOwnerModuleName(buf);
            if (!string.IsNullOrEmpty(name)) _ownerModuleCache[(pid, tag)] = name;
            return name;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private unsafe string? ResolveUdpOwner(ref IpHelperNative.MIB_UDPROW_OWNER_MODULE row)
    {
        ulong tag = row.OwningModuleInfo[0];
        if (tag == 0) return null;
        int pid = (int)row.dwOwningPid;
        if (_ownerModuleCache.TryGetValue((pid, tag), out var cached)) return cached;

        int size = 1024;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            uint res = IpHelperNative.GetOwnerModuleFromUdpEntry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            if (res == IpHelperNative.ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(size);
                res = IpHelperNative.GetOwnerModuleFromUdpEntry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            }
            if (res != IpHelperNative.NO_ERROR) return null;
            string? name = ExtractOwnerModuleName(buf);
            if (!string.IsNullOrEmpty(name)) _ownerModuleCache[(pid, tag)] = name;
            return name;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private unsafe string? ResolveUdp6Owner(ref IpHelperNative.MIB_UDP6ROW_OWNER_MODULE row)
    {
        ulong tag = row.OwningModuleInfo[0];
        if (tag == 0) return null;
        int pid = (int)row.dwOwningPid;
        if (_ownerModuleCache.TryGetValue((pid, tag), out var cached)) return cached;

        int size = 1024;
        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            uint res = IpHelperNative.GetOwnerModuleFromUdp6Entry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            if (res == IpHelperNative.ERROR_INSUFFICIENT_BUFFER)
            {
                Marshal.FreeHGlobal(buf);
                buf = Marshal.AllocHGlobal(size);
                res = IpHelperNative.GetOwnerModuleFromUdp6Entry(ref row, IpHelperNative.TCPIP_OWNER_MODULE_INFO_BASIC, buf, ref size);
            }
            if (res != IpHelperNative.NO_ERROR) return null;
            string? name = ExtractOwnerModuleName(buf);
            if (!string.IsNullOrEmpty(name)) _ownerModuleCache[(pid, tag)] = name;
            return name;
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    private static string? ExtractOwnerModuleName(IntPtr buf)
    {
        var info = Marshal.PtrToStructure<IpHelperNative.TCPIP_OWNER_MODULE_BASIC_INFO>(buf);
        return info.pModuleName != IntPtr.Zero ? Marshal.PtrToStringUni(info.pModuleName) : null;
    }

    private static unsafe string ReadIpv6(byte* ptr, Span<byte> temp)
    {
        for (int i = 0; i < 16; i++) temp[i] = ptr[i];
        return new IPAddress(temp).ToString();
    }
}
