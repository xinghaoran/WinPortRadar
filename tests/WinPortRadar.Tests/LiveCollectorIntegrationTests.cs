using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using WinPortRadar.Collectors;
using WinPortRadar.Models;
using Xunit;

namespace WinPortRadar.Tests;

public sealed class LiveCollectorIntegrationTests
{
    [Fact]
    public void NativeStructSizesMatchWindowsX64Abi()
    {
        // Verify ABI assumptions via reflection on internal native types
        var asm = typeof(PortTableCollector).Assembly;
        var tcpRow = asm.GetType("WinPortRadar.Native.IpHelperNative+MIB_TCPROW_OWNER_MODULE", throwOnError: true)!;
        var tcp6Row = asm.GetType("WinPortRadar.Native.IpHelperNative+MIB_TCP6ROW_OWNER_MODULE", throwOnError: true)!;
        var udpRow = asm.GetType("WinPortRadar.Native.IpHelperNative+MIB_UDPROW_OWNER_MODULE", throwOnError: true)!;
        var udp6Row = asm.GetType("WinPortRadar.Native.IpHelperNative+MIB_UDP6ROW_OWNER_MODULE", throwOnError: true)!;
        var propInfo = asm.GetType("WinPortRadar.Native.EtwNative+EVENT_PROPERTY_INFO", throwOnError: true)!;

        Assert.Equal(160, Marshal.SizeOf(tcpRow));
        Assert.Equal(192, Marshal.SizeOf(tcp6Row));
        Assert.Equal(160, Marshal.SizeOf(udpRow));
        Assert.Equal(176, Marshal.SizeOf(udp6Row));
        Assert.Equal(24, Marshal.SizeOf(propInfo));
    }

    [Fact]
    public void CollectsRealLocalTcpAndUdpPortsWithProcessMetadata()
    {
        using var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        int tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;

        using var udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        int udpPort = ((IPEndPoint)udpClient.Client.LocalEndPoint!).Port;

        int myPid = Environment.ProcessId;
        var collector = new PortTableCollector();
        var snapshot = collector.Collect();

        Assert.Contains(snapshot.TcpListeners, e => e.LocalPort == tcpPort && e.Pid == myPid);
        Assert.Contains(snapshot.UdpBindings, e => e.LocalPort == udpPort && e.Pid == myPid);

        var procResolver = new ProcessMetadataResolver();
        var meta = procResolver.Resolve(myPid);
        Assert.False(string.IsNullOrWhiteSpace(meta.ProcessName));
        Assert.False(string.IsNullOrWhiteSpace(meta.ExecutablePath));
        Assert.False(string.IsNullOrWhiteSpace(meta.CommandLine));
    }

    [Fact]
    public async Task EtwEngineStartsOrDegradesGracefullyWithoutThrowing()
    {
        long observedBytes = 0;
        using var tcpListener = new TcpListener(IPAddress.Loopback, 0);
        tcpListener.Start();
        int tcpPort = ((IPEndPoint)tcpListener.LocalEndpoint).Port;

        using var etw = new KernelNetworkEtwEngine(evt =>
        {
            if (evt.DstPort == tcpPort || evt.SrcPort == tcpPort)
            {
                Interlocked.Add(ref observedBytes, evt.ByteCount);
            }
        });

        etw.Start();

        Assert.True(
            etw.Status is EtwStatus.Running or EtwStatus.AccessDenied,
            $"Unexpected ETW status: {etw.Status} ({etw.StatusMessage})");

        if (etw.Status == EtwStatus.Running)
        {
            // Generate loopback TCP traffic and wait briefly for ETW buffer flush
            var acceptTask = Task.Run(async () =>
            {
                using var serverClient = await tcpListener.AcceptTcpClientAsync();
                byte[] buf = new byte[4096];
                _ = await serverClient.GetStream().ReadAsync(buf);
            });

            using (var client = new TcpClient())
            {
                await client.ConnectAsync(IPAddress.Loopback, tcpPort);
                byte[] payload = new byte[4096];
                await client.GetStream().WriteAsync(payload);
                await client.GetStream().FlushAsync();
            }

            await acceptTask.WaitAsync(TimeSpan.FromSeconds(3));
            await Task.Delay(1500);
            Assert.True(Interlocked.Read(ref observedBytes) > 0, "Expected ETW to capture loopback TCP bytes.");
        }
    }
}
