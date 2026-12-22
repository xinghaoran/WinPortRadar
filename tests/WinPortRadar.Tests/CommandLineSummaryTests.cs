using WinPortRadar.Collectors;
using Xunit;

namespace WinPortRadar.Tests;

public sealed class CommandLineSummaryTests
{
    [Fact]
    public void SummarizesCommonServerRuntimes()
    {
        Assert.Equal(
            "Java: order-api-2.1.jar",
            CommandLineSummarizer.Summarize("java", "java -Xms512m -jar \"C:\\apps\\order-api-2.1.jar\" --server.port=8080", null));

        Assert.Equal(
            "Spring: billing-service",
            CommandLineSummarizer.Summarize("java", "java -Dspring.application.name=billing-service com.example.App", null));

        Assert.Equal(
            ".NET: InventoryApi.dll",
            CommandLineSummarizer.Summarize("dotnet", "dotnet \"C:\\srv\\InventoryApi.dll\"", null));

        Assert.Equal(
            "Node: dist/server.js",
            CommandLineSummarizer.Summarize("node", "node --max-old-space-size=2048 C:\\web\\dist\\server.js", null));

        Assert.Equal(
            "Python: -m uvicorn",
            CommandLineSummarizer.Summarize("python", "python -m uvicorn main:app --host 0.0.0.0 --port 8000", null));

        Assert.Equal(
            "IIS 应用池: ErpPortalPool",
            CommandLineSummarizer.Summarize("w3wp", "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"ErpPortalPool\" -v \"v4.0\"", null));
    }

    [Fact]
    public void ParsesNetshHttpServiceStateOutput()
    {
        const string sample = """
            Snapshot of HTTP service state (Request Queue View):
            -----------------------------------------------------
            Request queue name: DefaultAppPool
                Version: 2.0
                State: Active
                Process IDs:
                    3420
                URL groups:
                URL group ID: FE00000120000001
                    Number of registered URLs: 2
                    Registered URLs:
                        HTTP://*:80/
                        HTTPS://+:443/api/
            Request queue name: WinRM
                Process IDs:
                    1188
                Registered URLs:
                    http://*:5985/wsman/
            """;

        var map = HttpSysBindingResolver.ParseServiceStateOutput(sample);

        Assert.True(map.ContainsKey(80));
        Assert.Contains(map[80], x => x.Contains("http://*:80/") && x.Contains("DefaultAppPool"));

        Assert.True(map.ContainsKey(443));
        Assert.Contains(map[443], x => x.Contains("https://+:443/api/") && x.Contains("DefaultAppPool"));

        Assert.True(map.ContainsKey(5985));
        Assert.Contains(map[5985], x => x.Contains("http://*:5985/wsman/") && x.Contains("WinRM"));
    }
}
