using CompareShopAuthAPI.Data;
using CompareShopAuthAPI.Application;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Testcontainers.MsSql;
using Xunit;

namespace CompareShopAuthAPI.Tests;

public sealed class AuthEventRetentionServiceTests : IAsyncLifetime
{
    private readonly MsSqlContainer sql = new MsSqlBuilder().WithPassword("Aa1!" + Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16))).Build();
    private readonly DateTimeOffset now = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    public async Task InitializeAsync()
    {
        await sql.StartAsync();
        await using var db = CreateDb();
        await db.Database.MigrateAsync();
    }

    public Task DisposeAsync() => sql.DisposeAsync().AsTask();

    [Fact]
    public async Task DeletesOnlyEventsOlderThanDefaultThirtyDayCutoffAndProcessesEveryBatch()
    {
        await AddEvents(1_002, now.AddDays(-31));
        await AddEvents(1, now.AddDays(-30));
        await AddEvents(1, now.AddDays(-29));

        var deleted = await CreateService().CleanupOnceAsync();

        Assert.Equal(1_002, deleted);
        await using var db = CreateDb();
        Assert.Equal(new[] { now.AddDays(-30), now.AddDays(-29) }, await db.AuthEvents.OrderBy(x => x.OccurredAt).Select(x => x.OccurredAt).ToArrayAsync());
    }

    [Fact]
    public async Task UsesConfiguredRetentionDays()
    {
        await AddEvents(1, now.AddDays(-11));
        await AddEvents(1, now.AddDays(-9));

        var deleted = await CreateService("10").CleanupOnceAsync();

        Assert.Equal(1, deleted);
        await using var db = CreateDb();
        Assert.Equal(now.AddDays(-9), (await db.AuthEvents.SingleAsync()).OccurredAt);
    }

    [Theory]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("invalid")]
    public async Task InvalidRetentionConfigurationDoesNotDeleteEvents(string configuredDays)
    {
        await AddEvents(1, now.AddDays(-100));

        var deleted = await CreateService(configuredDays).CleanupOnceAsync();

        Assert.Equal(0, deleted);
        await using var db = CreateDb();
        Assert.Equal(1, await db.AuthEvents.CountAsync());
    }

    [Fact]
    public async Task HostedServiceRunsCleanupImmediatelyOnStart()
    {
        await AddEvents(1, now.AddDays(-31));
        var service = CreateService();

        await service.StartAsync(CancellationToken.None);
        try
        {
            await WaitUntilDeleted();
        }
        finally
        {
            await service.StopAsync(CancellationToken.None);
        }
    }

    private AuthDbContext CreateDb() => new(new DbContextOptionsBuilder<AuthDbContext>().UseSqlServer(sql.GetConnectionString()).Options);

    private AuthEventRetentionService CreateService(string? configuredDays = null)
    {
        var services = new ServiceCollection();
        services.AddDbContext<AuthDbContext>(options => options.UseSqlServer(sql.GetConnectionString()));
        var provider = services.BuildServiceProvider();
        var configurationValues = configuredDays is null ? new Dictionary<string, string?>() : new Dictionary<string, string?> { ["Retention:AuthEventDays"] = configuredDays };
        return new AuthEventRetentionService(provider.GetRequiredService<IServiceScopeFactory>(), new ConfigurationBuilder().AddInMemoryCollection(configurationValues).Build(), new FixedTimeProvider(now), NullLogger<AuthEventRetentionService>.Instance);
    }

    private async Task AddEvents(int count, DateTimeOffset occurredAt)
    {
        await using var db = CreateDb();
        db.AuthEvents.AddRange(Enumerable.Range(0, count).Select(_ => new AuthEvent { Type = "test", OccurredAt = occurredAt }));
        await db.SaveChangesAsync();
    }

    private async Task WaitUntilDeleted()
    {
        for (var attempt = 0; attempt < 50; attempt++)
        {
            await using var db = CreateDb();
            if (!await db.AuthEvents.AnyAsync()) return;
            await Task.Delay(100);
        }
        Assert.Fail("The hosted retention service did not run its initial cleanup.");
    }

    private sealed class FixedTimeProvider(DateTimeOffset utcNow) : TimeProvider
    {
        public override DateTimeOffset GetUtcNow() => utcNow;
    }
}
