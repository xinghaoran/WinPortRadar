using System.Text;
using System.Text.Json;
using WinPortRadar.Config;
using WinPortRadar.Models;
using WinPortRadar.Services;

namespace WinPortRadar.Web;

public static class ApiEndpoints
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
    };

    private sealed record LoginRequest(string? Username, string? Password);
    private sealed record ChangePasswordRequest(string? CurrentPassword, string? NewPassword, string? NewUsername);

    public static void MapWinPortRadarApis(this WebApplication app)
    {
        // Security response headers
        app.Use(async (ctx, next) =>
        {
            ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
            ctx.Response.Headers["X-Frame-Options"] = "DENY";
            ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
            await next();
        });

        app.MapGet("/api/auth/status", (HttpContext ctx, AuthService auth, ConfigStore configStore) =>
        {
            var token = ctx.Request.Cookies[AuthService.SessionCookieName];
            var session = auth.ValidateSessionToken(token);
            var cfg = configStore.Snapshot;
            return Results.Json(new
            {
                authenticated = session.IsValid,
                username = session.IsValid ? session.Username : null,
                mustChangePassword = cfg.MustChangePassword,
                hostName = Environment.MachineName,
                version = typeof(ApiEndpoints).Assembly.GetName().Version?.ToString(3) ?? "1.0.0",
            }, JsonOptions);
        });

        app.MapPost("/api/auth/login", async (HttpContext ctx, AuthService auth, ConfigStore configStore) =>
        {
            LoginRequest? req;
            try
            {
                req = await ctx.Request.ReadFromJsonAsync<LoginRequest>(JsonOptions);
            }
            catch
            {
                return Results.Json(new { ok = false, error = "INVALID_JSON", message = "请求格式无效。" }, JsonOptions, statusCode: 400);
            }

            string remoteIp = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
            var res = auth.Login(req?.Username, req?.Password, remoteIp);
            if (!res.Success)
            {
                int code = res.ErrorCode == "RATE_LIMITED" ? StatusCodes.Status429TooManyRequests : StatusCodes.Status401Unauthorized;
                if (res.RetryAfterSeconds > 0)
                {
                    ctx.Response.Headers.RetryAfter = res.RetryAfterSeconds.ToString();
                }
                return Results.Json(new { ok = false, error = res.ErrorCode, message = res.Message, retryAfterSeconds = res.RetryAfterSeconds }, JsonOptions, statusCode: code);
            }

            SetSessionCookie(ctx, res.SessionToken!, configStore.Snapshot.SessionTimeoutHours);
            return Results.Json(new
            {
                ok = true,
                username = res.Username,
                mustChangePassword = res.MustChangePassword,
            }, JsonOptions);
        });

        app.MapPost("/api/auth/logout", (HttpContext ctx) =>
        {
            ctx.Response.Cookies.Delete(AuthService.SessionCookieName, new CookieOptions { Path = "/" });
            return Results.Json(new { ok = true }, JsonOptions);
        });

        app.MapPost("/api/auth/change-password", async (HttpContext ctx, AuthService auth, ConfigStore configStore) =>
        {
            var token = ctx.Request.Cookies[AuthService.SessionCookieName];
            var session = auth.ValidateSessionToken(token);
            if (!session.IsValid)
            {
                return Results.Json(new { ok = false, error = "UNAUTHORIZED", message = "请先登录后再修改密码。" }, JsonOptions, statusCode: 401);
            }

            ChangePasswordRequest? req;
            try
            {
                req = await ctx.Request.ReadFromJsonAsync<ChangePasswordRequest>(JsonOptions);
            }
            catch
            {
                return Results.Json(new { ok = false, error = "INVALID_JSON", message = "请求格式无效。" }, JsonOptions, statusCode: 400);
            }

            var res = auth.ChangePassword(req?.CurrentPassword, req?.NewPassword, req?.NewUsername);
            if (!res.Success)
            {
                return Results.Json(new { ok = false, error = res.ErrorCode, message = res.Message }, JsonOptions, statusCode: 400);
            }

            SetSessionCookie(ctx, res.SessionToken!, configStore.Snapshot.SessionTimeoutHours);
            return Results.Json(new
            {
                ok = true,
                username = res.Username,
                mustChangePassword = false,
            }, JsonOptions);
        });

        app.MapGet("/api/snapshot", (HttpContext ctx, AuthService auth, PortTrafficAggregator aggregator) =>
        {
            var guard = EnsureAuthorizedAndReady(ctx, auth);
            if (guard is not null) return guard;

            return Results.Json(aggregator.LatestSnapshot, JsonOptions);
        });

        app.MapGet("/api/ports/{protocol}/{port:int}/{pid:int}", (
            string protocol,
            int port,
            int pid,
            HttpContext ctx,
            AuthService auth,
            PortTrafficAggregator aggregator) =>
        {
            var guard = EnsureAuthorizedAndReady(ctx, auth);
            if (guard is not null) return guard;

            var detail = aggregator.GetPortDetail(protocol, port, pid);
            if (detail is null)
            {
                return Results.Json(new { error = "NOT_FOUND", message = "未找到该端口记录（可能已关闭）。" }, JsonOptions, statusCode: 404);
            }

            return Results.Json(detail, JsonOptions);
        });

        app.MapGet("/api/stream", async (
            HttpContext ctx,
            AuthService auth,
            MonitorHostedService monitor,
            PortTrafficAggregator aggregator,
            CancellationToken ct) =>
        {
            var guard = EnsureAuthorizedAndReady(ctx, auth);
            if (guard is not null)
            {
                await guard.ExecuteAsync(ctx);
                return;
            }

            ctx.Response.ContentType = "text/event-stream; charset=utf-8";
            ctx.Response.Headers.CacheControl = "no-cache";
            ctx.Response.Headers["X-Accel-Buffering"] = "no";

            var (subId, reader) = monitor.Subscribe();
            try
            {
                // Push current snapshot immediately
                string initialJson = JsonSerializer.Serialize(aggregator.LatestSnapshot, JsonOptions);
                await ctx.Response.WriteAsync($"data: {initialJson}\n\n", ct);
                await ctx.Response.Body.FlushAsync(ct);

                while (!ct.IsCancellationRequested)
                {
                    using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    timeoutCts.CancelAfter(TimeSpan.FromSeconds(15));
                    try
                    {
                        if (await reader.WaitToReadAsync(timeoutCts.Token))
                        {
                            while (reader.TryRead(out var snap))
                            {
                                string json = JsonSerializer.Serialize(snap, JsonOptions);
                                await ctx.Response.WriteAsync($"data: {json}\n\n", ct);
                                await ctx.Response.Body.FlushAsync(ct);
                            }
                        }
                        else
                        {
                            break;
                        }
                    }
                    catch (OperationCanceledException) when (!ct.IsCancellationRequested)
                    {
                        await ctx.Response.WriteAsync(": ping\n\n", ct);
                        await ctx.Response.Body.FlushAsync(ct);
                    }
                }
            }
            catch (OperationCanceledException)
            {
                // Client disconnected
            }
            finally
            {
                monitor.Unsubscribe(subId);
            }
        });

        app.MapGet("/api/export", (
            string? format,
            HttpContext ctx,
            AuthService auth,
            PortTrafficAggregator aggregator) =>
        {
            var guard = EnsureAuthorizedAndReady(ctx, auth);
            if (guard is not null) return guard;

            var snap = aggregator.LatestSnapshot;
            string ts = DateTimeOffset.Now.ToString("yyyyMMdd_HHmmss");
            string fmt = (format ?? "csv").Trim().ToLowerInvariant();

            if (fmt == "json")
            {
                string json = JsonSerializer.Serialize(snap, new JsonSerializerOptions
                {
                    PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
                    WriteIndented = true,
                });
                return Results.File(
                    Encoding.UTF8.GetBytes(json),
                    "application/json; charset=utf-8",
                    $"WinPortRadar_{snap.HostName}_{ts}.json");
            }

            string csv = BuildCsv(snap);
            byte[] bom = Encoding.UTF8.GetPreamble();
            byte[] body = Encoding.UTF8.GetBytes(csv);
            byte[] full = new byte[bom.Length + body.Length];
            Buffer.BlockCopy(bom, 0, full, 0, bom.Length);
            Buffer.BlockCopy(body, 0, full, bom.Length, body.Length);

            return Results.File(
                full,
                "text/csv; charset=utf-8",
                $"WinPortRadar_{snap.HostName}_{ts}.csv");
        });
    }

    private static IResult? EnsureAuthorizedAndReady(HttpContext ctx, AuthService auth)
    {
        var token = ctx.Request.Cookies[AuthService.SessionCookieName];
        var session = auth.ValidateSessionToken(token);
        if (!session.IsValid)
        {
            return Results.Json(
                new { error = "UNAUTHORIZED", message = "未登录或会话已过期，请重新登录。" },
                JsonOptions,
                statusCode: StatusCodes.Status401Unauthorized);
        }

        if (session.MustChangePassword)
        {
            return Results.Json(
                new { error = "MUST_CHANGE_PASSWORD", message = "首次登录请先重置默认密码。" },
                JsonOptions,
                statusCode: StatusCodes.Status403Forbidden);
        }

        return null;
    }

    private static void SetSessionCookie(HttpContext ctx, string token, int timeoutHours)
    {
        ctx.Response.Cookies.Append(AuthService.SessionCookieName, token, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = TimeSpan.FromHours(timeoutHours),
            Secure = ctx.Request.IsHttps,
        });
    }

    public static string BuildCsv(MonitorSnapshotDto snapshot)
    {
        var sb = new StringBuilder();
        sb.AppendLine("协议,端口,地址族,绑定地址,暴露范围,状态,PID,程序名称,业务摘要,Windows服务,HTTP.sys绑定,流量状态,实时入站(B/s),实时出站(B/s),累计入站(B),累计出站(B),活跃连接数,最近活跃时间(本地),静默时长(秒),程序路径,启动命令行");

        foreach (var p in snapshot.Ports)
        {
            string scope = p.ExposureScope switch
            {
                "all" => "对外监听",
                "interface" => "指定网卡",
                _ => "仅本机",
            };
            string status = p.TrafficStatus switch
            {
                "active" => "实时有流量",
                "recent" => "近期有流量",
                _ => "暂无流量",
            };
            string services = string.Join("; ", p.Services.Select(s => $"{s.ServiceName}({s.DisplayName})"));
            string httpSys = string.Join("; ", p.HttpSysBindings);
            string lastTraffic = p.LastTrafficUtc.HasValue
                ? p.LastTrafficUtc.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss")
                : "";

            sb.Append(Csv(p.Protocol)).Append(',')
              .Append(p.LocalPort).Append(',')
              .Append(Csv(p.AddressFamily)).Append(',')
              .Append(Csv(string.Join(" | ", p.BindAddresses))).Append(',')
              .Append(Csv(scope)).Append(',')
              .Append(Csv(p.State)).Append(',')
              .Append(p.Pid).Append(',')
              .Append(Csv(p.ProcessName)).Append(',')
              .Append(Csv(p.AppSummary)).Append(',')
              .Append(Csv(services)).Append(',')
              .Append(Csv(httpSys)).Append(',')
              .Append(Csv(status)).Append(',')
              .Append(p.RxBytesPerSec).Append(',')
              .Append(p.TxBytesPerSec).Append(',')
              .Append(p.TotalRxBytes).Append(',')
              .Append(p.TotalTxBytes).Append(',')
              .Append(p.ActiveConnectionCount).Append(',')
              .Append(Csv(lastTraffic)).Append(',')
              .Append(p.IdleSeconds).Append(',')
              .Append(Csv(p.ExecutablePath ?? "")).Append(',')
              .Append(Csv(p.CommandLine ?? ""))
              .AppendLine();
        }

        return sb.ToString();
    }

    private static string Csv(string value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        if (value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r'))
        {
            return "\"" + value.Replace("\"", "\"\"") + "\"";
        }
        return value;
    }
}
