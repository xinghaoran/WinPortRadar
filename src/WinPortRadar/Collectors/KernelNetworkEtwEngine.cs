using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using WinPortRadar.Models;
using WinPortRadar.Native;

namespace WinPortRadar.Collectors;

public sealed class KernelNetworkEtwEngine : IDisposable
{
    public const string SessionName = "WinPortRadar-NetTrace";

    private sealed record EventFieldLayout(
        int PidOffset,
        int SizeOffset,
        int DestAddrOffset,
        int SrcAddrOffset,
        int DestPortOffset,
        int SrcPortOffset,
        bool IsIpv6);

    private readonly Action<NetworkTrafficEvent> _onTraffic;
    private readonly ConcurrentDictionary<(ushort Id, byte Version), EventFieldLayout?> _layoutCache = new();
    private EtwNative.EventRecordCallback? _callback; // Keep alive to prevent GC during ProcessTrace
    private ulong _sessionHandle;
    private ulong _consumerHandle = EtwNative.INVALID_PROCESSTRACE_HANDLE;
    private Thread? _traceThread;
    private volatile bool _stopping;

    public EtwStatus Status { get; private set; } = EtwStatus.Disabled;
    public string StatusMessage { get; private set; } = "未启动";

    public KernelNetworkEtwEngine(Action<NetworkTrafficEvent> onTraffic)
    {
        _onTraffic = onTraffic;
    }

    public void Start()
    {
        Stop();
        _stopping = false;

        try
        {
            // Clean up any stale session with the same name
            StopSessionByName(SessionName);

            uint startStatus = StartRealtimeSession(out _sessionHandle);
            if (startStatus == EtwNative.ERROR_ACCESS_DENIED)
            {
                Status = EtwStatus.AccessDenied;
                StatusMessage = "当前非管理员权限，无法启用内核 ETW 端口流量监测；请以管理员身份运行或安装为 Windows 服务。";
                return;
            }

            if (startStatus == EtwNative.ERROR_ALREADY_EXISTS)
            {
                StopSessionByName(SessionName);
                startStatus = StartRealtimeSession(out _sessionHandle);
            }

            if (startStatus != EtwNative.ERROR_SUCCESS)
            {
                Status = EtwStatus.Error;
                StatusMessage = $"ETW 会话启动失败 (Win32 错误码: {startStatus})";
                return;
            }

            uint enableStatus = EtwNative.EnableTraceEx2(
                _sessionHandle,
                in EtwNative.KernelNetworkProviderGuid,
                EtwNative.EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                EtwNative.TRACE_LEVEL_INFORMATION,
                EtwNative.KERNEL_NETWORK_KEYWORD_IPV4 | EtwNative.KERNEL_NETWORK_KEYWORD_IPV6,
                0,
                0,
                IntPtr.Zero);

            if (enableStatus != EtwNative.ERROR_SUCCESS)
            {
                if (enableStatus == EtwNative.ERROR_ACCESS_DENIED)
                {
                    Status = EtwStatus.AccessDenied;
                    StatusMessage = "当前非管理员权限，无法启用内核 ETW 端口流量监测；请以管理员身份运行或安装为 Windows 服务。";
                }
                else
                {
                    Status = EtwStatus.Error;
                    StatusMessage = $"ETW 内核网络提供程序订阅失败 (Win32 错误码: {enableStatus})";
                }
                StopSessionByName(SessionName);
                _sessionHandle = 0;
                return;
            }

            _callback = OnEventRecord;
            var logfile = new EtwNative.EVENT_TRACE_LOGFILEW
            {
                LoggerName = SessionName,
                ProcessTraceMode = EtwNative.PROCESS_TRACE_MODE_REAL_TIME | EtwNative.PROCESS_TRACE_MODE_EVENT_RECORD,
                EventRecordCallback = _callback,
            };

            _consumerHandle = EtwNative.OpenTraceW(ref logfile);
            if (_consumerHandle == EtwNative.INVALID_PROCESSTRACE_HANDLE)
            {
                int err = Marshal.GetLastWin32Error();
                Status = err == (int)EtwNative.ERROR_ACCESS_DENIED ? EtwStatus.AccessDenied : EtwStatus.Error;
                StatusMessage = $"ETW 实时流打开失败 (Win32 错误码: {err})";
                StopSessionByName(SessionName);
                _sessionHandle = 0;
                return;
            }

            ulong handleCopy = _consumerHandle;
            _traceThread = new Thread(() =>
            {
                try
                {
                    EtwNative.ProcessTrace([handleCopy], 1, IntPtr.Zero, IntPtr.Zero);
                }
                catch (Exception ex)
                {
                    if (!_stopping)
                    {
                        Status = EtwStatus.Error;
                        StatusMessage = $"ETW 消费线程异常: {ex.Message}";
                    }
                }
            })
            {
                IsBackground = true,
                Name = "WinPortRadar-ETW",
            };
            _traceThread.Start();

            Status = EtwStatus.Running;
            StatusMessage = "内核级 ETW 实时端口流量监测运行中 (TCP/UDP v4+v6)";
        }
        catch (Exception ex)
        {
            Status = EtwStatus.Error;
            StatusMessage = $"ETW 初始化异常: {ex.Message}";
        }
    }

    public void Stop()
    {
        _stopping = true;

        if (_consumerHandle != EtwNative.INVALID_PROCESSTRACE_HANDLE)
        {
            try { EtwNative.CloseTrace(_consumerHandle); } catch { }
            _consumerHandle = EtwNative.INVALID_PROCESSTRACE_HANDLE;
        }

        if (_sessionHandle != 0)
        {
            StopSessionByName(SessionName);
            _sessionHandle = 0;
        }

        if (_traceThread is not null && _traceThread.IsAlive)
        {
            _traceThread.Join(1500);
            _traceThread = null;
        }
    }

    public void Dispose()
    {
        Stop();
    }

    private static uint StartRealtimeSession(out ulong handle)
    {
        int propsSize = Marshal.SizeOf<EtwNative.EVENT_TRACE_PROPERTIES>();
        int nameBytes = (SessionName.Length + 1) * 2;
        int totalSize = propsSize + nameBytes;
        IntPtr buffer = Marshal.AllocHGlobal(totalSize);

        try
        {
            unsafe
            {
                new Span<byte>((void*)buffer, totalSize).Clear();
            }

            var props = new EtwNative.EVENT_TRACE_PROPERTIES
            {
                Wnode = new EtwNative.WNODE_HEADER
                {
                    BufferSize = (uint)totalSize,
                    ClientContext = 1, // QPC clock
                    Flags = EtwNative.WNODE_FLAG_TRACED_GUID,
                    Guid = Guid.NewGuid(),
                },
                BufferSize = 64,         // 64 KB per buffer
                MinimumBuffers = 8,
                MaximumBuffers = 64,
                LogFileMode = EtwNative.EVENT_TRACE_REAL_TIME_MODE,
                FlushTimer = 1,          // Flush every 1 second for responsive real-time rates
                LoggerNameOffset = (uint)propsSize,
            };

            Marshal.StructureToPtr(props, buffer, false);
            byte[] encodedName = System.Text.Encoding.Unicode.GetBytes(SessionName + '\0');
            Marshal.Copy(encodedName, 0, buffer + propsSize, encodedName.Length);

            return EtwNative.StartTraceW(out handle, SessionName, buffer);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private static void StopSessionByName(string sessionName)
    {
        int propsSize = Marshal.SizeOf<EtwNative.EVENT_TRACE_PROPERTIES>();
        int nameBytes = (sessionName.Length + 1) * 2;
        int totalSize = propsSize + nameBytes;
        IntPtr buffer = Marshal.AllocHGlobal(totalSize);

        try
        {
            unsafe
            {
                new Span<byte>((void*)buffer, totalSize).Clear();
            }

            var props = new EtwNative.EVENT_TRACE_PROPERTIES
            {
                Wnode = new EtwNative.WNODE_HEADER
                {
                    BufferSize = (uint)totalSize,
                    Flags = EtwNative.WNODE_FLAG_TRACED_GUID,
                },
                LoggerNameOffset = (uint)propsSize,
            };

            Marshal.StructureToPtr(props, buffer, false);
            EtwNative.ControlTraceW(0, sessionName, buffer, EtwNative.EVENT_TRACE_CONTROL_STOP);
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    private unsafe void OnEventRecord(ref EtwNative.EVENT_RECORD record)
    {
        if (record.EventHeader.ProviderId != EtwNative.KernelNetworkProviderGuid)
            return;

        ushort eventId = record.EventHeader.EventDescriptor.Id;
        string protocol;
        bool isSend;
        bool isIpv6;

        // Avoid double counting TCPCOPY (18 / 34)
        switch (eventId)
        {
            case 10: protocol = "TCP"; isSend = true; isIpv6 = false; break;
            case 11: protocol = "TCP"; isSend = false; isIpv6 = false; break;
            case 26: protocol = "TCP"; isSend = true; isIpv6 = true; break;
            case 27: protocol = "TCP"; isSend = false; isIpv6 = true; break;
            case 42: protocol = "UDP"; isSend = true; isIpv6 = false; break;
            case 43: protocol = "UDP"; isSend = false; isIpv6 = false; break;
            case 58: protocol = "UDP"; isSend = true; isIpv6 = true; break;
            case 59: protocol = "UDP"; isSend = false; isIpv6 = true; break;
            default: return;
        }

        if (record.UserData == IntPtr.Zero || record.UserDataLength == 0)
            return;

        var layoutKey = (eventId, record.EventHeader.EventDescriptor.Version);
        if (!_layoutCache.TryGetValue(layoutKey, out var layout))
        {
            layout = ResolveLayout(ref record, isIpv6);
            _layoutCache[layoutKey] = layout;
        }

        if (layout is null)
            return;

        int minLen = Math.Max(
            Math.Max(layout.SrcPortOffset + 2, layout.DestPortOffset + 2),
            Math.Max(layout.PidOffset + 4, layout.SizeOffset + 4));
        if (record.UserDataLength < minLen)
            return;

        byte* data = (byte*)record.UserData;
        uint payloadPid = *(uint*)(data + layout.PidOffset);
        uint byteSize = *(uint*)(data + layout.SizeOffset);

        int pid = payloadPid > 0 && payloadPid != uint.MaxValue
            ? (int)payloadPid
            : (int)record.EventHeader.ProcessId;

        if (byteSize == 0 || pid < 0)
            return;

        ushort dport = BinaryPrimitives.ReverseEndianness(*(ushort*)(data + layout.DestPortOffset));
        ushort sport = BinaryPrimitives.ReverseEndianness(*(ushort*)(data + layout.SrcPortOffset));

        string dstIp;
        string srcIp;
        if (!isIpv6)
        {
            dstIp = new IPAddress(new ReadOnlySpan<byte>(data + layout.DestAddrOffset, 4)).ToString();
            srcIp = new IPAddress(new ReadOnlySpan<byte>(data + layout.SrcAddrOffset, 4)).ToString();
        }
        else
        {
            dstIp = new IPAddress(new ReadOnlySpan<byte>(data + layout.DestAddrOffset, 16)).ToString();
            srcIp = new IPAddress(new ReadOnlySpan<byte>(data + layout.SrcAddrOffset, 16)).ToString();
        }

        _onTraffic(new NetworkTrafficEvent(protocol, pid, isSend, (int)Math.Min(byteSize, int.MaxValue), srcIp, sport, dstIp, dport));
    }

    private static unsafe EventFieldLayout? ResolveLayout(ref EtwNative.EVENT_RECORD record, bool isIpv6)
    {
        // Try dynamic TDH schema lookup first for cross-version Windows Server compatibility
        uint bufSize = 0;
        uint status = EtwNative.TdhGetEventInformation(ref record, 0, IntPtr.Zero, IntPtr.Zero, ref bufSize);
        if (status == EtwNative.ERROR_INSUFFICIENT_BUFFER && bufSize > 0 && bufSize < 65536)
        {
            IntPtr buf = Marshal.AllocHGlobal((int)bufSize);
            try
            {
                status = EtwNative.TdhGetEventInformation(ref record, 0, IntPtr.Zero, buf, ref bufSize);
                if (status == EtwNative.ERROR_SUCCESS)
                {
                    var info = *(EtwNative.TRACE_EVENT_INFO*)buf;
                    int propArrayOffset = Marshal.SizeOf<EtwNative.TRACE_EVENT_INFO>();
                    int propSize = Marshal.SizeOf<EtwNative.EVENT_PROPERTY_INFO>();

                    int offset = 0;
                    int pidOff = -1, sizeOff = -1, daddrOff = -1, saddrOff = -1, dportOff = -1, sportOff = -1;

                    for (uint i = 0; i < info.TopLevelPropertyCount; i++)
                    {
                        var prop = *(EtwNative.EVENT_PROPERTY_INFO*)(buf + propArrayOffset + (int)i * propSize);
                        string? name = prop.NameOffset > 0 ? Marshal.PtrToStringUni(buf + (int)prop.NameOffset) : null;

                        if (name is not null)
                        {
                            switch (name.ToLowerInvariant())
                            {
                                case "pid": pidOff = offset; break;
                                case "size": sizeOff = offset; break;
                                case "daddr": daddrOff = offset; break;
                                case "saddr": saddrOff = offset; break;
                                case "dport": dportOff = offset; break;
                                case "sport": sportOff = offset; break;
                            }
                        }

                        int fieldLen = prop.Length;
                        if (fieldLen == 0)
                        {
                            // Common TDH InTypes for Microsoft-Windows-Kernel-Network
                            fieldLen = prop.InType switch
                            {
                                7 or 8 => 4,    // INT32 / UINT32
                                5 or 6 => 2,    // INT16 / UINT16
                                9 or 10 => 8,   // INT64 / UINT64
                                15 => 16,       // GUID / IPv6 binary
                                14 => isIpv6 ? 16 : 4, // Binary
                                _ => 4,
                            };
                        }

                        // daddr/saddr on IPv6 are always 16 bytes
                        if (isIpv6 && name is "daddr" or "saddr")
                        {
                            fieldLen = 16;
                        }
                        else if (!isIpv6 && name is "daddr" or "saddr")
                        {
                            fieldLen = 4;
                        }

                        offset += fieldLen;
                    }

                    if (pidOff >= 0 && sizeOff >= 0 && daddrOff >= 0 && saddrOff >= 0 && dportOff >= 0 && sportOff >= 0)
                    {
                        return new EventFieldLayout(pidOff, sizeOff, daddrOff, saddrOff, dportOff, sportOff, isIpv6);
                    }
                }
            }
            catch
            {
                // Fall back to standard offsets below
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }

        // Standard Microsoft-Windows-Kernel-Network MOF/manifest offsets
        return isIpv6
            ? new EventFieldLayout(PidOffset: 0, SizeOffset: 4, DestAddrOffset: 8, SrcAddrOffset: 24, DestPortOffset: 40, SrcPortOffset: 42, IsIpv6: true)
            : new EventFieldLayout(PidOffset: 0, SizeOffset: 4, DestAddrOffset: 8, SrcAddrOffset: 12, DestPortOffset: 16, SrcPortOffset: 18, IsIpv6: false);
    }
}
