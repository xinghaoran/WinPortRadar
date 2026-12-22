using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.ServiceProcess;
using Microsoft.Extensions.Hosting.WindowsServices;
using WinPortRadar.Collectors;
using WinPortRadar.Config;
using WinPortRadar.Services;
using WinPortRadar.Web;

namespace WinPortRadar;

public static class Program
{
    public static int Main(string[] args)
    {
        if (TryHandleCliCommand(args, out int exitCode))
        {
            return exitCode;
        }

        string? explicitConfig = GetArgValue(args, "--config");
        bool forceServiceConfig = args.Contains("--service-config", StringComparer.OrdinalIgnoreCase);
        string configPath = ConfigStore.ResolveConfigPath(explicitConfig, forceServiceConfig);

        var configStore = new ConfigStore(configPath);
        var cfg = configStore.Snapshot;

        string? listenOverride = GetArgValue(args, "--listen");
        if (!string.IsNullOrWhiteSpace(listenOverride))
        {
            configStore.Update(c => c.ListenUrl = listenOverride.Trim());
            cfg = configStore.Snapshot;
        }

        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            Args = args,
            ContentRootPath = AppContext.BaseDirectory,
        });

        builder.Host.UseWindowsService(options =>
        {
            options.ServiceName = "WinPortRadar";
        });

        builder.WebHost.UseUrls(cfg.ListenUrl);
        builder.Logging.ClearProviders();
        builder.Logging.AddConsole();
        if (WindowsServiceHelpers.IsWindowsService())
        {
            builder.Logging.AddEventLog();
        }
        builder.Logging.SetMinimumLevel(LogLevel.Information);
        builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

        int ownListenPort = cfg.GetListenPort();

        builder.Services.AddSingleton(configStore);
        builder.Services.AddSingleton<AuthService>();
        builder.Services.AddSingleton<PortTableCollector>();
        builder.Services.AddSingleton<ProcessMetadataResolver>();
        builder.Services.AddSingleton<WindowsServiceResolver>();
        builder.Services.AddSingleton<HttpSysBindingResolver>();
        builder.Services.AddSingleton(sp => new PortTrafficAggregator(
            sp.GetRequiredService<ProcessMetadataResolver>(),
            sp.GetRequiredService<WindowsServiceResolver>(),
            sp.GetRequiredService<HttpSysBindingResolver>(),
            ownListenPort,
            cfg.ListenUrl,
            cfg.IdleThresholdSeconds));
        builder.Services.AddSingleton<MonitorHostedService>();
        builder.Services.AddHostedService(sp => sp.GetRequiredService<MonitorHostedService>());

        var app = builder.Build();
        app.MapWinPortRadarApis();
        app.MapEmbeddedUi();

        app.Lifetime.ApplicationStarted.Register(() =>
        {
            var logger = app.Services.GetRequiredService<ILoggerFactory>().CreateLogger("WinPortRadar");
            logger.LogInformation("WinPortRadar started. Config: {ConfigPath}", configStore.ConfigPath);
            logger.LogInformation("Listen URL: {ListenUrl}", cfg.ListenUrl);
            logger.LogInformation("Local URL:  http://127.0.0.1:{Port}", ownListenPort);
            foreach (var ip in GetLanIpv4Addresses())
            {
                logger.LogInformation("LAN URL:    http://{Ip}:{Port}", ip, ownListenPort);
            }
            if (cfg.MustChangePassword)
            {
                logger.LogWarning("Default credentials active (admin / admin). Password reset is REQUIRED on first login.");
            }
        });

        app.Run();
        return 0;
    }

    private static bool TryHandleCliCommand(string[] args, out int exitCode)
    {
        exitCode = 0;
        if (args.Length == 0) return false;

        string? explicitConfig = GetArgValue(args, "--config");
        bool forceServiceConfig = args.Contains("--service-config", StringComparer.OrdinalIgnoreCase);

        if (args.Contains("--help", StringComparer.OrdinalIgnoreCase) || args.Contains("-h", StringComparer.OrdinalIgnoreCase))
        {
            Console.WriteLine("""
                WinPortRadar - Windows Server 端口占用、服务归属与实时流量监测服务

                用法:
                  WinPortRadar.exe                                 启动监测服务（控制台模式或 Windows 服务）
                  WinPortRadar.exe --config <path>                 指定配置文件路径
                  WinPortRadar.exe --service-config                使用服务默认配置路径 (%ProgramData%\WinPortRadar\config.json)
                  WinPortRadar.exe --set-password <pwd> [选项]     设置管理员密码（可选 --username / --port / --bind / --force-reset）
                  WinPortRadar.exe --set-port <port> [--bind <ip>] 仅修改监听端口与绑定地址
                  WinPortRadar.exe --reset-default-password        重置回默认账号密码 admin / admin（首次登录强制修改）
                  WinPortRadar.exe --status                        查看当前配置与 Windows 服务状态
                """);
            return true;
        }

        if (args.Contains("--status", StringComparer.OrdinalIgnoreCase))
        {
            string path = ConfigStore.ResolveConfigPath(explicitConfig, forceServiceConfig);
            var store = new ConfigStore(path);
            var cfg = store.Snapshot;
            Console.WriteLine($"ConfigPath:         {store.ConfigPath}");
            Console.WriteLine($"ListenUrl:          {cfg.ListenUrl}");
            Console.WriteLine($"Username:           {cfg.Username}");
            Console.WriteLine($"MustChangePassword: {cfg.MustChangePassword}");
            Console.WriteLine($"EnableEtw:          {cfg.EnableEtw}");
            try
            {
                using var sc = new ServiceController("WinPortRadar");
                Console.WriteLine($"WindowsService:     {sc.Status}");
            }
            catch
            {
                Console.WriteLine("WindowsService:     未安装");
            }
            return true;
        }

        if (args.Contains("--reset-default-password", StringComparer.OrdinalIgnoreCase))
        {
            string path = ConfigStore.ResolveConfigPath(explicitConfig, forceServiceConfig);
            var store = new ConfigStore(path);
            var (hash, salt) = AppConfig.HashPassword(AppConfig.DefaultPassword);
            store.Update(c =>
            {
                c.Username = AppConfig.DefaultUsername;
                c.PasswordHash = hash;
                c.PasswordSalt = salt;
                c.MustChangePassword = true;
            });
            Console.WriteLine($"已重置默认账号密码为 admin / admin（首次登录需修改）。配置: {store.ConfigPath}");
            return true;
        }

        string? newPwd = GetArgValue(args, "--set-password");
        if (newPwd is not null)
        {
            if (newPwd.Length < 6)
            {
                Console.Error.WriteLine("错误: 密码长度不能少于 6 位。");
                exitCode = 1;
                return true;
            }
            if (string.Equals(newPwd, AppConfig.DefaultPassword, StringComparison.OrdinalIgnoreCase))
            {
                Console.Error.WriteLine("错误: 不能将自定义密码设为默认弱密码 admin。");
                exitCode = 1;
                return true;
            }

            string path = ConfigStore.ResolveConfigPath(explicitConfig, forceServiceConfig);
            var store = new ConfigStore(path);
            string? username = GetArgValue(args, "--username");
            string? portStr = GetArgValue(args, "--port");
            string? bind = GetArgValue(args, "--bind");
            bool forceReset = args.Contains("--force-reset", StringComparer.OrdinalIgnoreCase);

            var (hash, salt) = AppConfig.HashPassword(newPwd);
            store.Update(c =>
            {
                if (!string.IsNullOrWhiteSpace(username)) c.Username = username.Trim();
                c.PasswordHash = hash;
                c.PasswordSalt = salt;
                c.MustChangePassword = forceReset;
                if (int.TryParse(portStr, out int p) && p is >= 1 and <= 65535)
                {
                    string host = string.IsNullOrWhiteSpace(bind) ? "0.0.0.0" : bind.Trim();
                    c.ListenUrl = $"http://{host}:{p}";
                }
                else if (!string.IsNullOrWhiteSpace(bind))
                {
                    c.ListenUrl = $"http://{bind.Trim()}:{c.GetListenPort()}";
                }
            });

            Console.WriteLine($"已更新密码与配置: {store.ConfigPath} (监听: {store.Snapshot.ListenUrl})");
            return true;
        }

        string? setPortStr = GetArgValue(args, "--set-port");
        if (setPortStr is not null)
        {
            if (!int.TryParse(setPortStr, out int p) || p is < 1 or > 65535)
            {
                Console.Error.WriteLine("错误: 端口号必须在 1-65535 之间。");
                exitCode = 1;
                return true;
            }

            string path = ConfigStore.ResolveConfigPath(explicitConfig, forceServiceConfig);
            var store = new ConfigStore(path);
            string? bind = GetArgValue(args, "--bind");
            store.Update(c =>
            {
                string host = string.IsNullOrWhiteSpace(bind) ? "0.0.0.0" : bind.Trim();
                c.ListenUrl = $"http://{host}:{p}";
            });
            Console.WriteLine($"已更新监听地址为: {store.Snapshot.ListenUrl} (配置: {store.ConfigPath})");
            return true;
        }

        return false;
    }

    private static string? GetArgValue(string[] args, string flag)
    {
        for (int i = 0; i < args.Length - 1; i++)
        {
            if (string.Equals(args[i], flag, StringComparison.OrdinalIgnoreCase))
            {
                return args[i + 1];
            }
        }
        return null;
    }

    private static List<string> GetLanIpv4Addresses()
    {
        var ips = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
                foreach (var ua in ni.GetIPProperties().UnicastAddresses)
                {
                    if (ua.Address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(ua.Address))
                    {
                        ips.Add(ua.Address.ToString());
                    }
                }
            }
        }
        catch { }
        return ips;
    }
}
