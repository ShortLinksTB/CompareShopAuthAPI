using System.Diagnostics;
using CompareShopAuthAPI.Security;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Configuration;
using Xunit;

namespace CompareShopAuthAPI.Tests;

public sealed class ResponseTimingTests
{
    [Theory]
    [InlineData("/api/v1/auth/register")]
    [InlineData("/api/v1/auth/forgot-password")]
    [InlineData("/api/v1/auth/login")]
    public async Task SensitiveAccountEndpointResponsesMeetConfiguredMinimum(string path)
    {
        var middleware = CreateMiddleware();
        for (var i = 0; i < 10; i++) await MeasureAsync(middleware, path);
        var elapsed = new List<TimeSpan>(100);
        for (var i = 0; i < 100; i++) elapsed.Add(await MeasureAsync(middleware, path));

        Assert.True(Percentile(elapsed, 0.10) >= TimeSpan.FromMilliseconds(15),
            $"At least 90% of responses must meet the configured 20 ms minimum (with 5 ms scheduler tolerance); p10 was {Percentile(elapsed, 0.10).TotalMilliseconds:F1} ms.");
    }

    [Fact]
    public async Task UnrelatedEndpointIsNotDelayed()
    {
        var middleware = CreateMiddleware();
        var elapsed = new List<TimeSpan>(100);
        for (var i = 0; i < 10; i++)
        {
            await MeasureAsync(middleware, "/api/v1/auth/me");
            await MeasureDirectAsync();
        }
        for (var i = 0; i < 100; i++)
        {
            // Pair the middleware path with its no-middleware baseline to cancel machine load.
            elapsed.Add(await MeasureAsync(middleware, "/api/v1/auth/me") - await MeasureDirectAsync());
            elapsed.Add(await MeasureDirectAsync() - await MeasureAsync(middleware, "/api/v1/auth/me"));
        }

        Assert.True(Percentile(elapsed.Select(x => x.Duration()).ToArray(), 0.50) < TimeSpan.FromMilliseconds(5),
            "The unrelated endpoint must remain within 5 ms of the no-middleware baseline at the median.");
    }

    private static async Task<TimeSpan> MeasureAsync(ResponseTimingMiddleware middleware, string path)
    {
        var context = new DefaultHttpContext();
        context.Request.Path = path;
        var timer = Stopwatch.StartNew();
        await middleware.InvokeAsync(context);
        return timer.Elapsed;
    }

    private static async Task<TimeSpan> MeasureDirectAsync()
    {
        var context = new DefaultHttpContext();
        var timer = Stopwatch.StartNew();
        await Task.CompletedTask;
        return timer.Elapsed;
    }

    private static TimeSpan Percentile(IReadOnlyCollection<TimeSpan> samples, double percentile)
    {
        var ordered = samples.OrderBy(x => x).ToArray();
        return ordered[Math.Clamp((int)Math.Ceiling(percentile * ordered.Length) - 1, 0, ordered.Length - 1)];
    }

    private static ResponseTimingMiddleware CreateMiddleware() => new(
        _ => Task.CompletedTask,
        new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["SecurityTiming:MinimumDurationMs"] = "20",
            ["SecurityTiming:JitterMs"] = "0"
        }).Build());
}
