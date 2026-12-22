using System.Runtime.InteropServices;
using WinPortRadar.Models;
using WinPortRadar.Native;

namespace WinPortRadar.Collectors;

public sealed class WindowsServiceResolver
{
    private sealed record ServiceMeta(string ServiceName, string DisplayName, string StartType, string? BinaryPath, int Pid);

    private readonly object _lock = new();
    private DateTimeOffset _lastRefreshUtc = DateTimeOffset.MinValue;
    private Dictionary<string, ServiceMeta> _byName = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<int, List<ServiceMeta>> _byPid = [];

    public void RefreshIfNeeded(TimeSpan? maxAge = null)
    {
        var age = maxAge ?? TimeSpan.FromSeconds(30);
        if (DateTimeOffset.UtcNow - _lastRefreshUtc < age) return;

        lock (_lock)
        {
            if (DateTimeOffset.UtcNow - _lastRefreshUtc < age) return;
            RefreshInternal();
            _lastRefreshUtc = DateTimeOffset.UtcNow;
        }
    }

    public List<WindowsServiceInfo> ResolveServices(int pid, string? ownerModuleName, Func<int, int?> getParentPid)
    {
        RefreshIfNeeded();

        Dictionary<string, ServiceMeta> byName;
        Dictionary<int, List<ServiceMeta>> byPid;
        lock (_lock)
        {
            byName = _byName;
            byPid = _byPid;
        }

        var results = new List<WindowsServiceInfo>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Exact match from TCP/UDP OwnerModule (pinpoints the exact service inside svchost.exe!)
        if (!string.IsNullOrWhiteSpace(ownerModuleName) && byName.TryGetValue(ownerModuleName, out var exact))
        {
            results.Add(new WindowsServiceInfo(exact.ServiceName, exact.DisplayName, exact.StartType, exact.BinaryPath, "OwnerModule"));
            seen.Add(exact.ServiceName);
            return results;
        }

        // 2. Direct PID match against running Windows services
        if (pid > 0 && byPid.TryGetValue(pid, out var directList))
        {
            foreach (var svc in directList)
            {
                if (seen.Add(svc.ServiceName))
                {
                    results.Add(new WindowsServiceInfo(svc.ServiceName, svc.DisplayName, svc.StartType, svc.BinaryPath, "ServicePid"));
                }
            }
            if (results.Count > 0) return results;
        }

        // 3. Walk up to 2 parent processes (handles NSSM / WinSW service wrappers)
        int currentPid = pid;
        for (int depth = 0; depth < 2; depth++)
        {
            int? parentPid = getParentPid(currentPid);
            if (parentPid is null or <= 4 || parentPid == currentPid) break;
            currentPid = parentPid.Value;

            if (byPid.TryGetValue(currentPid, out var parentServices))
            {
                foreach (var svc in parentServices)
                {
                    if (seen.Add(svc.ServiceName))
                    {
                        results.Add(new WindowsServiceInfo(svc.ServiceName, svc.DisplayName, svc.StartType, svc.BinaryPath, "ParentService"));
                    }
                }
                if (results.Count > 0) break;
            }
        }

        return results;
    }

    private void RefreshInternal()
    {
        IntPtr scm = ServiceNative.OpenSCManagerW(null, null, ServiceNative.SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return;

        var byName = new Dictionary<string, ServiceMeta>(StringComparer.OrdinalIgnoreCase);
        var byPid = new Dictionary<int, List<ServiceMeta>>();

        try
        {
            uint bytesNeeded = 0;
            uint servicesReturned = 0;
            uint resumeHandle = 0;

            ServiceNative.EnumServicesStatusExW(
                scm,
                ServiceNative.SC_ENUM_PROCESS_INFO,
                ServiceNative.SERVICE_WIN32,
                ServiceNative.SERVICE_ACTIVE,
                IntPtr.Zero,
                0,
                out bytesNeeded,
                out servicesReturned,
                ref resumeHandle,
                null);

            if (bytesNeeded == 0) return;

            IntPtr buf = Marshal.AllocHGlobal((int)bytesNeeded + 4096);
            try
            {
                resumeHandle = 0;
                if (!ServiceNative.EnumServicesStatusExW(
                        scm,
                        ServiceNative.SC_ENUM_PROCESS_INFO,
                        ServiceNative.SERVICE_WIN32,
                        ServiceNative.SERVICE_ACTIVE,
                        buf,
                        bytesNeeded + 4096,
                        out _,
                        out servicesReturned,
                        ref resumeHandle,
                        null))
                {
                    return;
                }

                int structSize = Marshal.SizeOf<ServiceNative.ENUM_SERVICE_STATUS_PROCESS>();
                for (int i = 0; i < servicesReturned; i++)
                {
                    var item = Marshal.PtrToStructure<ServiceNative.ENUM_SERVICE_STATUS_PROCESS>(buf + i * structSize);
                    string serviceName = Marshal.PtrToStringUni(item.lpServiceName) ?? string.Empty;
                    string displayName = Marshal.PtrToStringUni(item.lpDisplayName) ?? serviceName;
                    int pid = (int)item.ServiceStatusProcess.dwProcessId;
                    if (string.IsNullOrEmpty(serviceName)) continue;

                    string startType = "未知";
                    string? binPath = null;
                    if (_byName.TryGetValue(serviceName, out var existing))
                    {
                        startType = existing.StartType;
                        binPath = existing.BinaryPath;
                    }
                    else
                    {
                        (startType, binPath) = QueryServiceConfig(scm, serviceName);
                    }

                    var meta = new ServiceMeta(serviceName, displayName, startType, binPath, pid);
                    byName[serviceName] = meta;
                    if (pid > 0)
                    {
                        if (!byPid.TryGetValue(pid, out var list))
                        {
                            list = [];
                            byPid[pid] = list;
                        }
                        list.Add(meta);
                    }
                }
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            ServiceNative.CloseServiceHandle(scm);
        }

        _byName = byName;
        _byPid = byPid;
    }

    private static (string StartType, string? BinaryPath) QueryServiceConfig(IntPtr scm, string serviceName)
    {
        IntPtr svc = ServiceNative.OpenServiceW(scm, serviceName, ServiceNative.SERVICE_QUERY_CONFIG);
        if (svc == IntPtr.Zero) return ("未知", null);

        try
        {
            ServiceNative.QueryServiceConfigW(svc, IntPtr.Zero, 0, out uint needed);
            if (needed == 0) return ("未知", null);

            IntPtr buf = Marshal.AllocHGlobal((int)needed);
            try
            {
                if (!ServiceNative.QueryServiceConfigW(svc, buf, needed, out _))
                {
                    return ("未知", null);
                }

                var cfg = Marshal.PtrToStructure<ServiceNative.QUERY_SERVICE_CONFIG>(buf);
                string startType = ServiceNative.StartTypeToString(cfg.dwStartType);
                string? binPath = cfg.lpBinaryPathName != IntPtr.Zero ? Marshal.PtrToStringUni(cfg.lpBinaryPathName) : null;
                return (startType, binPath);
            }
            finally
            {
                Marshal.FreeHGlobal(buf);
            }
        }
        finally
        {
            ServiceNative.CloseServiceHandle(svc);
        }
    }
}
