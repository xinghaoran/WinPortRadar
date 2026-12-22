using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using WinPortRadar.Native;

namespace WinPortRadar.Collectors;

public sealed record ProcessMetadata(
    int Pid,
    string ProcessName,
    string AppSummary,
    string? ExecutablePath,
    string? CommandLine,
    int? ParentPid,
    DateTimeOffset? StartTimeUtc,
    long WorkingSetBytes);

public sealed class ProcessMetadataResolver
{
    private sealed record CachedEntry(long StartTimeFileTime, ProcessMetadata Metadata, DateTimeOffset CachedUtc);

    private readonly ConcurrentDictionary<int, CachedEntry> _cache = new();
    private DateTimeOffset _lastPruneUtc = DateTimeOffset.UtcNow;

    public ProcessMetadata Resolve(int pid)
    {
        if (pid == 0)
        {
            return new ProcessMetadata(0, "System Idle", "系统空闲进程", null, null, null, null, 0);
        }

        if (pid == 4)
        {
            return new ProcessMetadata(4, "System", "Windows 内核 / HTTP.sys", null, null, 0, null, 0);
        }

        long startFileTime = 0;
        long workingSet = 0;
        string? processName = null;
        string? exePath = null;
        string? commandLine = null;
        int? parentPid = null;

        IntPtr hLimited = ProcessNative.OpenProcess(ProcessNative.PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (hLimited != IntPtr.Zero)
        {
            try
            {
                if (ProcessNative.GetProcessTimes(hLimited, out long created, out _, out _, out _))
                {
                    startFileTime = created;
                }

                if (_cache.TryGetValue(pid, out var cached) && cached.StartTimeFileTime == startFileTime &&
                    (DateTimeOffset.UtcNow - cached.CachedUtc) < TimeSpan.FromSeconds(10))
                {
                    return cached.Metadata;
                }

                char[] pathBuf = new char[1024];
                uint len = (uint)pathBuf.Length;
                if (ProcessNative.QueryFullProcessImageNameW(hLimited, 0, pathBuf, ref len) && len > 0)
                {
                    exePath = new string(pathBuf, 0, (int)len);
                    processName = Path.GetFileNameWithoutExtension(exePath);
                }
            }
            finally
            {
                ProcessNative.CloseHandle(hLimited);
            }
        }

        try
        {
            using var proc = Process.GetProcessById(pid);
            processName ??= proc.ProcessName;
            workingSet = proc.WorkingSet64;
            if (startFileTime == 0)
            {
                try { startFileTime = proc.StartTime.ToFileTime(); } catch { }
            }
        }
        catch
        {
            if (_cache.TryGetValue(pid, out var stale))
            {
                return stale.Metadata;
            }
            processName ??= $"PID-{pid}";
        }

        (commandLine, parentPid) = ReadPebCommandLineAndParent(pid);

        DateTimeOffset? startUtc = startFileTime > 0
            ? DateTimeOffset.FromFileTime(startFileTime).ToUniversalTime()
            : null;

        string summary = CommandLineSummarizer.Summarize(processName ?? $"PID-{pid}", commandLine, exePath);
        var metadata = new ProcessMetadata(
            Pid: pid,
            ProcessName: processName ?? $"PID-{pid}",
            AppSummary: summary,
            ExecutablePath: exePath,
            CommandLine: commandLine,
            ParentPid: parentPid,
            StartTimeUtc: startUtc,
            WorkingSetBytes: workingSet);

        _cache[pid] = new CachedEntry(startFileTime, metadata, DateTimeOffset.UtcNow);
        PruneIfNeeded();
        return metadata;
    }

    public string? GetProcessNameFast(int pid)
    {
        if (pid <= 0) return null;
        if (pid == 4) return "System";
        if (_cache.TryGetValue(pid, out var cached)) return cached.Metadata.ProcessName;
        try
        {
            using var proc = Process.GetProcessById(pid);
            return proc.ProcessName;
        }
        catch
        {
            return null;
        }
    }

    private void PruneIfNeeded()
    {
        var now = DateTimeOffset.UtcNow;
        if (now - _lastPruneUtc < TimeSpan.FromMinutes(2)) return;
        _lastPruneUtc = now;

        var staleKeys = _cache
            .Where(kv => now - kv.Value.CachedUtc > TimeSpan.FromMinutes(5))
            .Select(kv => kv.Key)
            .ToList();
        foreach (var k in staleKeys)
        {
            _cache.TryRemove(k, out _);
        }
    }

    private static (string? CommandLine, int? ParentPid) ReadPebCommandLineAndParent(int pid)
    {
        if (!Environment.Is64BitProcess)
        {
            return (null, null);
        }

        IntPtr hProc = ProcessNative.OpenProcess(
            ProcessNative.PROCESS_QUERY_INFORMATION | ProcessNative.PROCESS_VM_READ,
            false,
            pid);
        if (hProc == IntPtr.Zero)
        {
            return (null, null);
        }

        try
        {
            var pbi = new ProcessNative.PROCESS_BASIC_INFORMATION();
            int status = ProcessNative.NtQueryInformationProcess(
                hProc,
                ProcessNative.ProcessBasicInformation,
                ref pbi,
                Marshal.SizeOf<ProcessNative.PROCESS_BASIC_INFORMATION>(),
                out _);
            if (status != 0)
            {
                return (null, null);
            }

            int? parentPid = pbi.InheritedFromUniqueProcessId != IntPtr.Zero
                ? pbi.InheritedFromUniqueProcessId.ToInt32()
                : null;

            if (pbi.PebBaseAddress == IntPtr.Zero)
            {
                return (null, parentPid);
            }

            // PEB->ProcessParameters is at offset 0x20 on 64-bit Windows
            byte[] ptrBuf = new byte[8];
            if (!ProcessNative.ReadProcessMemory(hProc, pbi.PebBaseAddress + 0x20, ptrBuf, 8, out nint read) || read != 8)
            {
                return (null, parentPid);
            }

            IntPtr processParams = (IntPtr)BitConverter.ToInt64(ptrBuf, 0);
            if (processParams == IntPtr.Zero)
            {
                return (null, parentPid);
            }

            // RTL_USER_PROCESS_PARAMETERS->CommandLine (UNICODE_STRING) is at offset 0x70 on 64-bit Windows
            byte[] usBuf = new byte[Marshal.SizeOf<ProcessNative.UNICODE_STRING>()];
            if (!ProcessNative.ReadProcessMemory(hProc, processParams + 0x70, usBuf, usBuf.Length, out read) || read != usBuf.Length)
            {
                return (null, parentPid);
            }

            ushort byteLen = BitConverter.ToUInt16(usBuf, 0);
            IntPtr cmdBufPtr = (IntPtr)BitConverter.ToInt64(usBuf, 8);
            if (byteLen == 0 || cmdBufPtr == IntPtr.Zero)
            {
                return (null, parentPid);
            }

            int toRead = Math.Min((int)byteLen, 32_768);
            byte[] cmdBytes = new byte[toRead];
            if (!ProcessNative.ReadProcessMemory(hProc, cmdBufPtr, cmdBytes, toRead, out read) || read <= 0)
            {
                return (null, parentPid);
            }

            string cmd = Encoding.Unicode.GetString(cmdBytes, 0, (int)read).TrimEnd('\0');
            return (cmd, parentPid);
        }
        catch
        {
            return (null, null);
        }
        finally
        {
            ProcessNative.CloseHandle(hProc);
        }
    }
}

public static partial class CommandLineSummarizer
{
    public static string Summarize(string processName, string? commandLine, string? exePath)
    {
        string name = (processName ?? string.Empty).Trim();
        string lower = name.ToLowerInvariant();
        string cmd = (commandLine ?? string.Empty).Trim();

        if (!string.IsNullOrEmpty(cmd))
        {
            // IIS Worker Process: w3wp.exe -ap "AppPoolName"
            if (lower is "w3wp")
            {
                var apMatch = IisAppPoolRegex().Match(cmd);
                if (apMatch.Success)
                {
                    return $"IIS 应用池: {apMatch.Groups["pool"].Value.Trim('"')}";
                }
                return "IIS 工作进程";
            }

            // Java: -jar xxx.jar / -Dspring.application.name=xxx / main class
            if (lower is "java" or "javaw")
            {
                var jarMatch = JavaJarRegex().Match(cmd);
                if (jarMatch.Success)
                {
                    return $"Java: {Path.GetFileName(jarMatch.Groups["jar"].Value.Trim('"'))}";
                }

                var springMatch = SpringAppRegex().Match(cmd);
                if (springMatch.Success)
                {
                    return $"Spring: {springMatch.Groups["name"].Value.Trim('"')}";
                }

                var args = SplitArguments(cmd);
                for (int i = 1; i < args.Count; i++)
                {
                    string a = args[i];
                    if (a is "-cp" or "-classpath" or "-p" or "--module-path")
                    {
                        i++;
                        continue;
                    }
                    if (a.StartsWith('-')) continue;
                    return $"Java: {a}";
                }
            }

            // .NET: dotnet MyApp.dll
            if (lower is "dotnet")
            {
                var dllMatch = DotnetDllRegex().Match(cmd);
                if (dllMatch.Success)
                {
                    return $".NET: {Path.GetFileName(dllMatch.Groups["dll"].Value.Trim('"'))}";
                }
            }

            // Node.js: node server.js
            if (lower is "node")
            {
                var args = SplitArguments(cmd);
                for (int i = 1; i < args.Count; i++)
                {
                    string a = args[i];
                    if (a.StartsWith('-')) continue;
                    return $"Node: {CompactScriptPath(a)}";
                }
            }

            // Python: python -m uvicorn ... or python app.py
            if (lower is "python" or "python3" or "pythonw")
            {
                var modMatch = PythonModuleRegex().Match(cmd);
                if (modMatch.Success)
                {
                    return $"Python: -m {modMatch.Groups["mod"].Value}";
                }

                var args = SplitArguments(cmd);
                for (int i = 1; i < args.Count; i++)
                {
                    string a = args[i];
                    if (a.StartsWith('-')) continue;
                    return $"Python: {CompactScriptPath(a)}";
                }
            }

            // PowerShell scripts
            if (lower is "powershell" or "pwsh")
            {
                var fileMatch = PsFileRegex().Match(cmd);
                if (fileMatch.Success)
                {
                    return $"PowerShell: {Path.GetFileName(fileMatch.Groups["file"].Value.Trim('"'))}";
                }
            }
        }

        // Friendly names for common server daemons
        string? friendly = lower switch
        {
            "sqlservr" => "SQL Server 数据库",
            "mysqld" => "MySQL 数据库",
            "postgres" => "PostgreSQL 数据库",
            "redis-server" => "Redis 缓存服务",
            "nginx" => "Nginx 反向代理 / Web",
            "httpd" => "Apache HTTP 服务器",
            "mongod" => "MongoDB 数据库",
            "dockerd" => "Docker 守护进程",
            "svchost" => "Windows 服务宿主",
            "lsass" => "Windows 安全认证 (LSASS)",
            "wininit" => "Windows 启动应用",
            "services" => "Windows 服务控制管理器",
            "spoolsv" => "打印后台处理服务",
            "system" => "Windows 内核 / HTTP.sys",
            "sshd" => "OpenSSH 服务",
            "dns" => "Windows DNS 服务器",
            "inetinfo" => "IIS 管理服务",
            "mqsvc" => "MSMQ 消息队列",
            _ => null,
        };

        if (friendly is not null)
        {
            return friendly;
        }

        if (!string.IsNullOrWhiteSpace(exePath) && File.Exists(exePath))
        {
            try
            {
                string? desc = FileVersionInfo.GetVersionInfo(exePath).FileDescription;
                if (!string.IsNullOrWhiteSpace(desc))
                {
                    return desc.Trim();
                }
            }
            catch { }
        }

        return string.IsNullOrWhiteSpace(name) ? "未知进程" : name;
    }

    private static string CompactScriptPath(string raw)
    {
        string cleaned = raw.Trim('"').Replace('/', '\\');
        string[] parts = cleaned.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            return $"{parts[^2]}/{parts[^1]}";
        }
        return parts.Length == 1 ? parts[0] : cleaned;
    }

    public static List<string> SplitArguments(string commandLine)
    {
        var result = new List<string>();
        var current = new StringBuilder();
        bool inQuotes = false;

        foreach (char c in commandLine)
        {
            if (c == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }
            if (char.IsWhiteSpace(c) && !inQuotes)
            {
                if (current.Length > 0)
                {
                    result.Add(current.ToString());
                    current.Clear();
                }
                continue;
            }
            current.Append(c);
        }

        if (current.Length > 0)
        {
            result.Add(current.ToString());
        }

        return result;
    }

    [GeneratedRegex(@"-ap\s+(?:""(?<pool>[^""]+)""|(?<pool>\S+))", RegexOptions.IgnoreCase)]
    private static partial Regex IisAppPoolRegex();

    [GeneratedRegex(@"-jar\s+(?:""(?<jar>[^""]+)""|(?<jar>\S+))", RegexOptions.IgnoreCase)]
    private static partial Regex JavaJarRegex();

    [GeneratedRegex(@"-Dspring\.application\.name=(?:""(?<name>[^""]+)""|(?<name>\S+))", RegexOptions.IgnoreCase)]
    private static partial Regex SpringAppRegex();

    [GeneratedRegex(@"(?:""(?<dll>[^""]+\.dll)""|(?<dll>\S+\.dll))", RegexOptions.IgnoreCase)]
    private static partial Regex DotnetDllRegex();

    [GeneratedRegex(@"(?:^|\s)-m\s+(?<mod>[\w\.]+)", RegexOptions.IgnoreCase)]
    private static partial Regex PythonModuleRegex();

    [GeneratedRegex(@"-File\s+(?:""(?<file>[^""]+)""|(?<file>\S+))", RegexOptions.IgnoreCase)]
    private static partial Regex PsFileRegex();
}
