using WinPortRadar.Config;
using WinPortRadar.Services;
using Xunit;

namespace WinPortRadar.Tests;

public sealed class AuthServiceTests : IDisposable
{
    private readonly string _tempDir;
    private readonly string _configPath;

    public AuthServiceTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), "WinPortRadarTests_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(_tempDir);
        _configPath = Path.Combine(_tempDir, "config.json");
    }

    public void Dispose()
    {
        try { Directory.Delete(_tempDir, true); } catch { }
    }

    [Fact]
    public void AutoInitializesWithAdminAdminAndRequiresPasswordReset()
    {
        var store = new ConfigStore(_configPath);
        var cfg = store.Snapshot;

        Assert.Equal("admin", cfg.Username);
        Assert.True(cfg.MustChangePassword);
        Assert.False(string.IsNullOrEmpty(cfg.PasswordHash));
        Assert.False(string.IsNullOrEmpty(cfg.PasswordSalt));
        Assert.NotEqual("admin", cfg.PasswordHash);

        var auth = new AuthService(store);
        var login = auth.Login("admin", "admin", "192.168.1.10");

        Assert.True(login.Success);
        Assert.True(login.MustChangePassword);
        Assert.Equal("admin", login.Username);
        Assert.False(string.IsNullOrWhiteSpace(login.SessionToken));

        var session = auth.ValidateSessionToken(login.SessionToken);
        Assert.True(session.IsValid);
        Assert.True(session.MustChangePassword);
    }

    [Fact]
    public void ChangePasswordValidatesWeakPasswordsAndInvalidatesOldToken()
    {
        var store = new ConfigStore(_configPath);
        var auth = new AuthService(store);

        var oldLogin = auth.Login("admin", "admin", "127.0.0.1");
        Assert.True(oldLogin.Success);

        // Rejects too short
        var tooShort = auth.ChangePassword("admin", "12345");
        Assert.False(tooShort.Success);
        Assert.Equal("WEAK_PASSWORD", tooShort.ErrorCode);

        // Rejects keeping "admin"
        var keepAdmin = auth.ChangePassword("admin", "ADMIN");
        Assert.False(keepAdmin.Success);
        Assert.Equal("WEAK_PASSWORD", keepAdmin.ErrorCode);

        // Rejects wrong current password
        var wrongCur = auth.ChangePassword("wrongpass", "StrongPass!1");
        Assert.False(wrongCur.Success);
        Assert.Equal("WRONG_PASSWORD", wrongCur.ErrorCode);

        // Succeeds with valid strong password
        var changed = auth.ChangePassword("admin", "StrongPass!1", "opsadmin");
        Assert.True(changed.Success);
        Assert.False(changed.MustChangePassword);
        Assert.Equal("opsadmin", changed.Username);

        // Old token must now be invalid because password stamp + username changed
        Assert.False(auth.ValidateSessionToken(oldLogin.SessionToken).IsValid);
        // New token must be valid and no longer require reset
        var newSession = auth.ValidateSessionToken(changed.SessionToken);
        Assert.True(newSession.IsValid);
        Assert.False(newSession.MustChangePassword);
        Assert.Equal("opsadmin", newSession.Username);

        // Reload from disk verifies persistence
        var reloaded = new ConfigStore(_configPath);
        Assert.False(reloaded.Snapshot.MustChangePassword);
        Assert.Equal("opsadmin", reloaded.Snapshot.Username);
    }

    [Fact]
    public void TamperedTokenIsRejected()
    {
        var store = new ConfigStore(_configPath);
        var auth = new AuthService(store);
        var login = auth.Login("admin", "admin", "127.0.0.1");
        Assert.True(login.Success);

        string tampered = login.SessionToken! + "a";
        Assert.False(auth.ValidateSessionToken(tampered).IsValid);

        var parts = login.SessionToken!.Split('.');
        string flippedPayload = parts[0][..^1] + (parts[0][^1] == 'A' ? 'B' : 'A');
        Assert.False(auth.ValidateSessionToken($"{flippedPayload}.{parts[1]}").IsValid);
    }

    [Fact]
    public void BruteForceLockoutTriggersAfterFiveFailedAttempts()
    {
        var now = DateTimeOffset.UtcNow;
        var store = new ConfigStore(_configPath);
        var auth = new AuthService(store, () => now);

        for (int i = 0; i < 4; i++)
        {
            var fail = auth.Login("admin", "wrong", "10.0.0.5");
            Assert.False(fail.Success);
            Assert.Equal("INVALID_CREDENTIALS", fail.ErrorCode);
        }

        var locked = auth.Login("admin", "wrong", "10.0.0.5");
        Assert.False(locked.Success);
        Assert.Equal("RATE_LIMITED", locked.ErrorCode);
        Assert.True(locked.RetryAfterSeconds > 0);

        // Even correct password is blocked during lockout for that IP
        var blockedGood = auth.Login("admin", "admin", "10.0.0.5");
        Assert.False(blockedGood.Success);
        Assert.Equal("RATE_LIMITED", blockedGood.ErrorCode);

        // Different IP is unaffected
        var otherIp = auth.Login("admin", "admin", "10.0.0.6");
        Assert.True(otherIp.Success);

        // After cooldown expires, original IP can log in
        now = now.AddMinutes(6);
        var unlocked = auth.Login("admin", "admin", "10.0.0.5");
        Assert.True(unlocked.Success);
    }
}
