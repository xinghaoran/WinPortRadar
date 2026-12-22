using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Hosting.WindowsServices;

namespace WinPortRadar.Config;

public sealed class AppConfig
{
    public const string DefaultListenUrl = "http://0.0.0.0:19090";
    public const string DefaultUsername = "admin";
    public const string DefaultPassword = "admin";
    public const int Pbkdf2Iterations = 100_000;
    public const int SaltSizeBytes = 16;
    public const int HashSizeBytes = 32;

    public string ListenUrl { get; set; } = DefaultListenUrl;
    public string Username { get; set; } = DefaultUsername;
    public string PasswordHash { get; set; } = string.Empty;
    public string PasswordSalt { get; set; } = string.Empty;
    public bool MustChangePassword { get; set; } = true;
    public string SessionSecret { get; set; } = string.Empty;
    public int SessionTimeoutHours { get; set; } = 12;
    public int SampleIntervalMs { get; set; } = 1000;
    public int IdleThresholdSeconds { get; set; } = 300;
    public bool EnableEtw { get; set; } = true;

    public static AppConfig CreateDefault()
    {
        var (hash, salt) = HashPassword(DefaultPassword);
        return new AppConfig
        {
            ListenUrl = DefaultListenUrl,
            Username = DefaultUsername,
            PasswordHash = hash,
            PasswordSalt = salt,
            MustChangePassword = true,
            SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)),
            SessionTimeoutHours = 12,
            SampleIntervalMs = 1000,
            IdleThresholdSeconds = 300,
            EnableEtw = true,
        };
    }

    public static (string HashBase64, string SaltBase64) HashPassword(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSizeBytes);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            HashSizeBytes);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    public static string HashPasswordWithSalt(string password, string saltBase64)
    {
        byte[] salt = Convert.FromBase64String(saltBase64);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(
            password,
            salt,
            Pbkdf2Iterations,
            HashAlgorithmName.SHA256,
            HashSizeBytes);
        return Convert.ToBase64String(hash);
    }

    public int GetListenPort()
    {
        var primary = ListenUrl.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
        if (!string.IsNullOrEmpty(primary) && Uri.TryCreate(primary.Replace("://+:", "://localhost:").Replace("://0.0.0.0:", "://localhost:").Replace("://*:", "://localhost:"), UriKind.Absolute, out var uri))
        {
            return uri.Port;
        }
        return 19090;
    }

    public AppConfig Clone() => new()
    {
        ListenUrl = ListenUrl,
        Username = Username,
        PasswordHash = PasswordHash,
        PasswordSalt = PasswordSalt,
        MustChangePassword = MustChangePassword,
        SessionSecret = SessionSecret,
        SessionTimeoutHours = SessionTimeoutHours,
        SampleIntervalMs = SampleIntervalMs,
        IdleThresholdSeconds = IdleThresholdSeconds,
        EnableEtw = EnableEtw,
    };
}

public sealed class ConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.Never,
    };

    private readonly object _lock = new();
    private AppConfig _current;

    public string ConfigPath { get; }

    public ConfigStore(string configPath)
    {
        ConfigPath = Path.GetFullPath(configPath);
        _current = LoadOrInitialize(ConfigPath);
    }

    public static string ResolveConfigPath(string? explicitConfigPath, bool forceServiceConfig)
    {
        if (!string.IsNullOrWhiteSpace(explicitConfigPath))
        {
            return Path.GetFullPath(explicitConfigPath);
        }

        if (forceServiceConfig || WindowsServiceHelpers.IsWindowsService())
        {
            string programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            return Path.Combine(programData, "WinPortRadar", "config.json");
        }

        return Path.Combine(AppContext.BaseDirectory, "config.json");
    }

    public AppConfig Snapshot
    {
        get
        {
            lock (_lock)
            {
                return _current.Clone();
            }
        }
    }

    public void Update(Action<AppConfig> mutator)
    {
        lock (_lock)
        {
            var next = _current.Clone();
            mutator(next);
            Normalize(next);
            SaveAtomic(ConfigPath, next);
            _current = next;
        }
    }

    private static AppConfig LoadOrInitialize(string path)
    {
        bool needsSave = false;
        AppConfig? config = null;

        if (File.Exists(path))
        {
            try
            {
                string json = File.ReadAllText(path);
                config = JsonSerializer.Deserialize<AppConfig>(json, JsonOptions);
            }
            catch
            {
                config = null;
            }
        }

        if (config is null)
        {
            config = AppConfig.CreateDefault();
            needsSave = true;
        }
        else
        {
            if (string.IsNullOrWhiteSpace(config.PasswordHash) || string.IsNullOrWhiteSpace(config.PasswordSalt))
            {
                var (hash, salt) = AppConfig.HashPassword(AppConfig.DefaultPassword);
                config.PasswordHash = hash;
                config.PasswordSalt = salt;
                config.MustChangePassword = true;
                needsSave = true;
            }

            if (string.IsNullOrWhiteSpace(config.Username))
            {
                config.Username = AppConfig.DefaultUsername;
                needsSave = true;
            }

            if (string.IsNullOrWhiteSpace(config.SessionSecret))
            {
                config.SessionSecret = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32));
                needsSave = true;
            }

            if (string.IsNullOrWhiteSpace(config.ListenUrl))
            {
                config.ListenUrl = AppConfig.DefaultListenUrl;
                needsSave = true;
            }

            Normalize(config);
        }

        if (needsSave)
        {
            SaveAtomic(path, config);
        }

        return config;
    }

    private static void Normalize(AppConfig config)
    {
        if (config.SessionTimeoutHours < 1) config.SessionTimeoutHours = 1;
        if (config.SessionTimeoutHours > 720) config.SessionTimeoutHours = 720;
        if (config.SampleIntervalMs < 500) config.SampleIntervalMs = 500;
        if (config.SampleIntervalMs > 10000) config.SampleIntervalMs = 10000;
        if (config.IdleThresholdSeconds < 10) config.IdleThresholdSeconds = 10;
        if (config.IdleThresholdSeconds > 86400) config.IdleThresholdSeconds = 86400;
    }

    private static void SaveAtomic(string path, AppConfig config)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }

        string tempPath = path + ".tmp";
        string json = JsonSerializer.Serialize(config, JsonOptions);
        File.WriteAllText(tempPath, json);
        File.Move(tempPath, path, overwrite: true);
    }
}
