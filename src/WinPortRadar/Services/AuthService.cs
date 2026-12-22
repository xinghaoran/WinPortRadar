using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;
using WinPortRadar.Config;

namespace WinPortRadar.Services;

public sealed record AuthResult(
    bool Success,
    string? ErrorCode = null,
    string? Message = null,
    int RetryAfterSeconds = 0,
    string? Username = null,
    bool MustChangePassword = false,
    string? SessionToken = null);

public sealed record SessionValidationResult(
    bool IsValid,
    string? Username = null,
    bool MustChangePassword = false);

public sealed class AuthService
{
    public const string SessionCookieName = "wpr_session";
    private const int MaxFailedAttempts = 5;
    private static readonly TimeSpan FailureWindow = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan LockoutDuration = TimeSpan.FromMinutes(5);

    private sealed class AttemptWindow
    {
        public int FailedCount;
        public DateTimeOffset FirstFailureUtc;
        public DateTimeOffset? LockedUntilUtc;
        public readonly object Gate = new();
    }

    private readonly ConfigStore _configStore;
    private readonly Func<DateTimeOffset> _clock;
    private readonly ConcurrentDictionary<string, AttemptWindow> _attempts = new(StringComparer.OrdinalIgnoreCase);

    public AuthService(ConfigStore configStore, Func<DateTimeOffset>? clock = null)
    {
        _configStore = configStore;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
    }

    public AuthResult Login(string? username, string? password, string remoteIp)
    {
        var now = _clock();
        string ipKey = string.IsNullOrWhiteSpace(remoteIp) ? "unknown" : remoteIp.Trim();

        int retryAfter = CheckLockoutSeconds(ipKey, now);
        if (retryAfter > 0)
        {
            return new AuthResult(
                Success: false,
                ErrorCode: "RATE_LIMITED",
                Message: $"登录失败次数过多，请在 {retryAfter} 秒后重试。",
                RetryAfterSeconds: retryAfter);
        }

        if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
        {
            RecordFailure(ipKey, now);
            return new AuthResult(false, "INVALID_CREDENTIALS", "用户名或密码错误。");
        }

        var cfg = _configStore.Snapshot;
        if (!VerifyCredentials(cfg, username.Trim(), password))
        {
            int lockSecs = RecordFailure(ipKey, now);
            if (lockSecs > 0)
            {
                return new AuthResult(
                    Success: false,
                    ErrorCode: "RATE_LIMITED",
                    Message: $"连续登录失败已达上限，请在 {lockSecs} 秒后重试。",
                    RetryAfterSeconds: lockSecs);
            }
            return new AuthResult(false, "INVALID_CREDENTIALS", "用户名或密码错误。");
        }

        _attempts.TryRemove(ipKey, out _);
        string token = IssueSessionToken(cfg, cfg.Username, now);
        return new AuthResult(
            Success: true,
            Username: cfg.Username,
            MustChangePassword: cfg.MustChangePassword,
            SessionToken: token);
    }

    public AuthResult ChangePassword(string? currentPassword, string? newPassword, string? newUsername = null)
    {
        if (string.IsNullOrEmpty(currentPassword) || string.IsNullOrEmpty(newPassword))
        {
            return new AuthResult(false, "INVALID_INPUT", "请输入当前密码和新密码。");
        }

        var cfg = _configStore.Snapshot;
        if (!VerifyPassword(cfg, currentPassword))
        {
            return new AuthResult(false, "WRONG_PASSWORD", "当前密码不正确。");
        }

        if (newPassword.Length < 6)
        {
            return new AuthResult(false, "WEAK_PASSWORD", "新密码长度不能少于 6 位。");
        }

        if (string.Equals(newPassword, AppConfig.DefaultPassword, StringComparison.OrdinalIgnoreCase))
        {
            return new AuthResult(false, "WEAK_PASSWORD", "新密码不能继续使用默认密码 admin。");
        }

        if (string.Equals(newPassword, currentPassword, StringComparison.Ordinal))
        {
            return new AuthResult(false, "SAME_PASSWORD", "新密码不能与当前密码相同。");
        }

        string targetUsername = cfg.Username;
        if (!string.IsNullOrWhiteSpace(newUsername))
        {
            string trimmed = newUsername.Trim();
            if (trimmed.Length is < 2 or > 32)
            {
                return new AuthResult(false, "INVALID_USERNAME", "用户名长度需在 2 到 32 个字符之间。");
            }
            targetUsername = trimmed;
        }

        var (hash, salt) = AppConfig.HashPassword(newPassword);
        _configStore.Update(c =>
        {
            c.Username = targetUsername;
            c.PasswordHash = hash;
            c.PasswordSalt = salt;
            c.MustChangePassword = false;
        });

        var updated = _configStore.Snapshot;
        string token = IssueSessionToken(updated, updated.Username, _clock());
        return new AuthResult(
            Success: true,
            Username: updated.Username,
            MustChangePassword: false,
            SessionToken: token);
    }

    public SessionValidationResult ValidateSessionToken(string? token)
    {
        if (string.IsNullOrWhiteSpace(token))
        {
            return new SessionValidationResult(false);
        }

        var parts = token.Split('.');
        if (parts.Length != 2)
        {
            return new SessionValidationResult(false);
        }

        var cfg = _configStore.Snapshot;
        if (string.IsNullOrWhiteSpace(cfg.SessionSecret))
        {
            return new SessionValidationResult(false);
        }

        byte[] payloadBytes;
        byte[] sigBytes;
        try
        {
            payloadBytes = Base64UrlDecode(parts[0]);
            sigBytes = Base64UrlDecode(parts[1]);
        }
        catch
        {
            return new SessionValidationResult(false);
        }

        byte[] expectedSig = ComputeHmac(cfg.SessionSecret, payloadBytes);
        if (!CryptographicOperations.FixedTimeEquals(sigBytes, expectedSig))
        {
            return new SessionValidationResult(false);
        }

        string payload = Encoding.UTF8.GetString(payloadBytes);
        var fields = payload.Split('|');
        if (fields.Length != 3)
        {
            return new SessionValidationResult(false);
        }

        string username = fields[0];
        if (!long.TryParse(fields[1], out long expUnix))
        {
            return new SessionValidationResult(false);
        }

        if (_clock().ToUnixTimeSeconds() >= expUnix)
        {
            return new SessionValidationResult(false);
        }

        if (!FixedTimeEqualsIgnoreCase(username, cfg.Username))
        {
            return new SessionValidationResult(false);
        }

        string expectedStamp = ComputePasswordStamp(cfg.PasswordHash);
        if (!CryptographicOperations.FixedTimeEquals(
                Encoding.UTF8.GetBytes(fields[2]),
                Encoding.UTF8.GetBytes(expectedStamp)))
        {
            return new SessionValidationResult(false);
        }

        return new SessionValidationResult(
            IsValid: true,
            Username: cfg.Username,
            MustChangePassword: cfg.MustChangePassword);
    }

    public string IssueSessionToken(string username)
    {
        return IssueSessionToken(_configStore.Snapshot, username, _clock());
    }

    private static string IssueSessionToken(AppConfig cfg, string username, DateTimeOffset now)
    {
        long expUnix = now.AddHours(cfg.SessionTimeoutHours).ToUnixTimeSeconds();
        string stamp = ComputePasswordStamp(cfg.PasswordHash);
        string payload = $"{username}|{expUnix}|{stamp}";
        byte[] payloadBytes = Encoding.UTF8.GetBytes(payload);
        byte[] sigBytes = ComputeHmac(cfg.SessionSecret, payloadBytes);
        return $"{Base64UrlEncode(payloadBytes)}.{Base64UrlEncode(sigBytes)}";
    }

    public static bool VerifyCredentials(AppConfig cfg, string username, string password)
    {
        bool userOk = FixedTimeEqualsIgnoreCase(username, cfg.Username);
        bool passOk = VerifyPassword(cfg, password);
        return userOk & passOk;
    }

    public static bool VerifyPassword(AppConfig cfg, string password)
    {
        if (string.IsNullOrEmpty(cfg.PasswordHash) || string.IsNullOrEmpty(cfg.PasswordSalt))
        {
            return false;
        }

        try
        {
            byte[] expectedHash = Convert.FromBase64String(cfg.PasswordHash);
            string computedBase64 = AppConfig.HashPasswordWithSalt(password, cfg.PasswordSalt);
            byte[] computedHash = Convert.FromBase64String(computedBase64);
            return CryptographicOperations.FixedTimeEquals(expectedHash, computedHash);
        }
        catch
        {
            return false;
        }
    }

    private int CheckLockoutSeconds(string ipKey, DateTimeOffset now)
    {
        if (!_attempts.TryGetValue(ipKey, out var window)) return 0;
        lock (window.Gate)
        {
            if (window.LockedUntilUtc is { } lockedUntil)
            {
                if (now < lockedUntil)
                {
                    return (int)Math.Ceiling((lockedUntil - now).TotalSeconds);
                }
                window.LockedUntilUtc = null;
                window.FailedCount = 0;
                window.FirstFailureUtc = now;
            }
            return 0;
        }
    }

    private int RecordFailure(string ipKey, DateTimeOffset now)
    {
        var window = _attempts.GetOrAdd(ipKey, _ => new AttemptWindow { FirstFailureUtc = now });
        lock (window.Gate)
        {
            if (now - window.FirstFailureUtc > FailureWindow)
            {
                window.FailedCount = 0;
                window.FirstFailureUtc = now;
            }

            window.FailedCount++;
            if (window.FailedCount >= MaxFailedAttempts)
            {
                window.LockedUntilUtc = now.Add(LockoutDuration);
                return (int)LockoutDuration.TotalSeconds;
            }
            return 0;
        }
    }

    private static string ComputePasswordStamp(string passwordHash)
    {
        byte[] digest = SHA256.HashData(Encoding.UTF8.GetBytes(passwordHash));
        return Convert.ToHexString(digest.AsSpan(0, 8));
    }

    private static byte[] ComputeHmac(string secretBase64, byte[] payload)
    {
        byte[] key = Convert.FromBase64String(secretBase64);
        using var hmac = new HMACSHA256(key);
        return hmac.ComputeHash(payload);
    }

    private static bool FixedTimeEqualsIgnoreCase(string a, string b)
    {
        byte[] aBytes = Encoding.UTF8.GetBytes(a.ToLowerInvariant());
        byte[] bBytes = Encoding.UTF8.GetBytes(b.ToLowerInvariant());
        return CryptographicOperations.FixedTimeEquals(aBytes, bBytes);
    }

    private static string Base64UrlEncode(byte[] data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    private static byte[] Base64UrlDecode(string value)
    {
        string padded = value.Replace('-', '+').Replace('_', '/');
        switch (padded.Length % 4)
        {
            case 2: padded += "=="; break;
            case 3: padded += "="; break;
        }
        return Convert.FromBase64String(padded);
    }
}
