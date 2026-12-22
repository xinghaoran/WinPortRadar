using System.Reflection;

namespace WinPortRadar.Web;

public static class EmbeddedUiExtensions
{
    private static readonly Assembly CurrentAssembly = typeof(EmbeddedUiExtensions).Assembly;

    private static readonly Dictionary<string, (string ResourceName, string ContentType)> Assets =
        new(StringComparer.OrdinalIgnoreCase)
        {
            ["/"] = ("WinPortRadar.wwwroot.index.html", "text/html; charset=utf-8"),
            ["/index.html"] = ("WinPortRadar.wwwroot.index.html", "text/html; charset=utf-8"),
            ["/app.css"] = ("WinPortRadar.wwwroot.app.css", "text/css; charset=utf-8"),
            ["/app.js"] = ("WinPortRadar.wwwroot.app.js", "application/javascript; charset=utf-8"),
        };

    public static void MapEmbeddedUi(this WebApplication app)
    {
        foreach (var (route, info) in Assets)
        {
            app.MapGet(route, async ctx =>
            {
                using var stream = CurrentAssembly.GetManifestResourceStream(info.ResourceName);
                if (stream is null)
                {
                    ctx.Response.StatusCode = StatusCodes.Status404NotFound;
                    await ctx.Response.WriteAsync($"Embedded asset not found: {info.ResourceName}");
                    return;
                }

                ctx.Response.ContentType = info.ContentType;
                ctx.Response.Headers.CacheControl = route is "/" or "/index.html"
                    ? "no-store"
                    : "no-cache";
                await stream.CopyToAsync(ctx.Response.Body);
            });
        }
    }
}
