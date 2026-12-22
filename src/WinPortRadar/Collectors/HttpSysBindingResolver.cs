using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace WinPortRadar.Collectors;

public sealed partial class HttpSysBindingResolver
{
    private readonly object _lock = new();
    private DateTimeOffset _lastRefreshUtc = DateTimeOffset.MinValue;
    private int _isRefreshing;
    private Dictionary<int, List<string>> _bindingsByPort = [];

    public List<string> GetBindings(int port)
    {
        lock (_lock)
        {
            return _bindingsByPort.TryGetValue(port, out var list) ? [.. list] : [];
        }
    }

    public void TriggerRefreshIfNeeded(bool hasSystemPorts)
    {
        if (!hasSystemPorts) return;
        if (DateTimeOffset.UtcNow - _lastRefreshUtc < TimeSpan.FromSeconds(30)) return;
        if (Interlocked.CompareExchange(ref _isRefreshing, 1, 0) != 0) return;

        _ = Task.Run(() =>
        {
            try
            {
                string? output = RunNetshHttpServiceState();
                if (!string.IsNullOrWhiteSpace(output))
                {
                    var parsed = ParseServiceStateOutput(output);
                    lock (_lock)
                    {
                        _bindingsByPort = parsed;
                        _lastRefreshUtc = DateTimeOffset.UtcNow;
                    }
                }
                else
                {
                    lock (_lock)
                    {
                        _lastRefreshUtc = DateTimeOffset.UtcNow;
                    }
                }
            }
            catch
            {
                lock (_lock)
                {
                    _lastRefreshUtc = DateTimeOffset.UtcNow;
                }
            }
            finally
            {
                Interlocked.Exchange(ref _isRefreshing, 0);
            }
        });
    }

    private static string? RunNetshHttpServiceState()
    {
        using var proc = new Process();
        proc.StartInfo = new ProcessStartInfo
        {
            FileName = "netsh.exe",
            Arguments = "http show servicestate view=requestq",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
            StandardOutputEncoding = Encoding.UTF8,
        };

        if (!proc.Start()) return null;
        string stdout = proc.StandardOutput.ReadToEnd();
        if (!proc.WaitForExit(3000))
        {
            try { proc.Kill(true); } catch { }
            return null;
        }
        return stdout;
    }

    public static Dictionary<int, List<string>> ParseServiceStateOutput(string output)
    {
        var map = new Dictionary<int, List<string>>();
        if (string.IsNullOrWhiteSpace(output)) return map;

        string? currentQueue = null;
        string? currentPids = null;
        bool inUrls = false;

        foreach (string rawLine in output.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            string line = rawLine.Trim();

            var queueMatch = QueueNameRegex().Match(line);
            if (queueMatch.Success)
            {
                currentQueue = queueMatch.Groups["name"].Value.Trim();
                currentPids = null;
                inUrls = false;
                continue;
            }

            if (line.StartsWith("Process IDs:", StringComparison.OrdinalIgnoreCase) ||
                line.StartsWith("进程 ID:", StringComparison.OrdinalIgnoreCase))
            {
                int colon = line.IndexOf(':');
                currentPids = colon >= 0 ? line[(colon + 1)..].Trim() : null;
                continue;
            }

            if (line.Contains("Registered URLs", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("已注册的 URL", StringComparison.OrdinalIgnoreCase))
            {
                inUrls = true;
                continue;
            }

            if (inUrls)
            {
                var urlMatch = HttpUrlRegex().Match(line);
                if (urlMatch.Success)
                {
                    string scheme = urlMatch.Groups["scheme"].Value.ToLowerInvariant();
                    string host = urlMatch.Groups["host"].Value;
                    string portStr = urlMatch.Groups["port"].Value;
                    string path = urlMatch.Groups["path"].Value;

                    int port = !string.IsNullOrEmpty(portStr) && int.TryParse(portStr, out int p)
                        ? p
                        : (scheme == "https" ? 443 : 80);

                    string desc = $"{scheme}://{host}:{port}{path}";
                    if (!string.IsNullOrWhiteSpace(currentQueue))
                    {
                        desc += $" [队列: {currentQueue}]";
                    }
                    else if (!string.IsNullOrWhiteSpace(currentPids))
                    {
                        desc += $" [PID: {currentPids}]";
                    }

                    if (!map.TryGetValue(port, out var list))
                    {
                        list = [];
                        map[port] = list;
                    }
                    if (!list.Contains(desc, StringComparer.OrdinalIgnoreCase))
                    {
                        list.Add(desc);
                    }
                }
                else if (line.EndsWith(':') && !line.Contains("http", StringComparison.OrdinalIgnoreCase))
                {
                    inUrls = false;
                }
            }
        }

        return map;
    }

    [GeneratedRegex(@"^(?:Request queue name|请求队列名称):\s*(?<name>.+)$", RegexOptions.IgnoreCase)]
    private static partial Regex QueueNameRegex();

    [GeneratedRegex(@"(?<scheme>https?)://(?<host>[^/:]+)(?::(?<port>\d+))?(?<path>/\S*)?", RegexOptions.IgnoreCase)]
    private static partial Regex HttpUrlRegex();
}
