using System.Runtime.InteropServices;

namespace WinPortRadar.Native;

internal static class IpHelperNative
{
    public const int AF_INET = 2;
    public const int AF_INET6 = 23;

    public const int TCP_TABLE_OWNER_MODULE_ALL = 8;
    public const int UDP_TABLE_OWNER_MODULE = 2;

    public const int TCPIP_OWNER_MODULE_INFO_BASIC = 0;

    public const uint NO_ERROR = 0;
    public const uint ERROR_INSUFFICIENT_BUFFER = 122;

    public const uint MIB_TCP_STATE_CLOSED = 1;
    public const uint MIB_TCP_STATE_LISTEN = 2;
    public const uint MIB_TCP_STATE_SYN_SENT = 3;
    public const uint MIB_TCP_STATE_SYN_RCVD = 4;
    public const uint MIB_TCP_STATE_ESTAB = 5;
    public const uint MIB_TCP_STATE_FIN_WAIT1 = 6;
    public const uint MIB_TCP_STATE_FIN_WAIT2 = 7;
    public const uint MIB_TCP_STATE_CLOSE_WAIT = 8;
    public const uint MIB_TCP_STATE_CLOSING = 9;
    public const uint MIB_TCP_STATE_LAST_ACK = 10;
    public const uint MIB_TCP_STATE_TIME_WAIT = 11;
    public const uint MIB_TCP_STATE_DELETE_TCB = 12;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetExtendedUdpTable(
        IntPtr pUdpTable,
        ref int pdwSize,
        [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf,
        int tableClass,
        uint reserved);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetOwnerModuleFromTcpEntry(
        ref MIB_TCPROW_OWNER_MODULE pTcpEntry,
        int infoClass,
        IntPtr pBuffer,
        ref int pdwSize);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetOwnerModuleFromTcp6Entry(
        ref MIB_TCP6ROW_OWNER_MODULE pTcpEntry,
        int infoClass,
        IntPtr pBuffer,
        ref int pdwSize);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetOwnerModuleFromUdpEntry(
        ref MIB_UDPROW_OWNER_MODULE pUdpEntry,
        int infoClass,
        IntPtr pBuffer,
        ref int pdwSize);

    [DllImport("iphlpapi.dll", SetLastError = true)]
    public static extern uint GetOwnerModuleFromUdp6Entry(
        ref MIB_UDP6ROW_OWNER_MODULE pUdpEntry,
        int infoClass,
        IntPtr pBuffer,
        ref int pdwSize);

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct MIB_TCPROW_OWNER_MODULE
    {
        public uint dwState;
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwRemoteAddr;
        public uint dwRemotePort;
        public uint dwOwningPid;
        public long liCreateTimestamp;
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct MIB_TCP6ROW_OWNER_MODULE
    {
        public fixed byte ucLocalAddr[16];
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public fixed byte ucRemoteAddr[16];
        public uint dwRemoteScopeId;
        public uint dwRemotePort;
        public uint dwState;
        public uint dwOwningPid;
        public long liCreateTimestamp;
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct MIB_UDPROW_OWNER_MODULE
    {
        public uint dwLocalAddr;
        public uint dwLocalPort;
        public uint dwOwningPid;
        public long liCreateTimestamp;
        public uint Flags;
        // 4 bytes padding before 8-byte aligned OwningModuleInfo on x64
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public unsafe struct MIB_UDP6ROW_OWNER_MODULE
    {
        public fixed byte ucLocalAddr[16];
        public uint dwLocalScopeId;
        public uint dwLocalPort;
        public uint dwOwningPid;
        public long liCreateTimestamp;
        public uint Flags;
        // 4 bytes padding before 8-byte aligned OwningModuleInfo on x64
        public fixed ulong OwningModuleInfo[16];
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct TCPIP_OWNER_MODULE_BASIC_INFO
    {
        public IntPtr pModuleName;
        public IntPtr pModulePath;
    }

    public static ushort ConvertPort(uint rawPort)
    {
        return (ushort)(((rawPort & 0xFF) << 8) | ((rawPort >> 8) & 0xFF));
    }

    public static string TcpStateToString(uint state) => state switch
    {
        MIB_TCP_STATE_CLOSED => "CLOSED",
        MIB_TCP_STATE_LISTEN => "LISTEN",
        MIB_TCP_STATE_SYN_SENT => "SYN_SENT",
        MIB_TCP_STATE_SYN_RCVD => "SYN_RCVD",
        MIB_TCP_STATE_ESTAB => "ESTABLISHED",
        MIB_TCP_STATE_FIN_WAIT1 => "FIN_WAIT1",
        MIB_TCP_STATE_FIN_WAIT2 => "FIN_WAIT2",
        MIB_TCP_STATE_CLOSE_WAIT => "CLOSE_WAIT",
        MIB_TCP_STATE_CLOSING => "CLOSING",
        MIB_TCP_STATE_LAST_ACK => "LAST_ACK",
        MIB_TCP_STATE_TIME_WAIT => "TIME_WAIT",
        MIB_TCP_STATE_DELETE_TCB => "DELETE_TCB",
        _ => $"STATE_{state}",
    };
}
