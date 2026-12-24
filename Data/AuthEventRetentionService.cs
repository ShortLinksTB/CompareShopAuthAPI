using Microsoft.EntityFrameworkCore;

namespace CompareShopAuthAPI.Data;

public sealed class AuthEventRetentionService(
    IServiceScopeFactory scopeFactory,
    IConfiguration configuration,
    TimeProvider clock,
    ILogger<AuthEventRetentionService> logger) : BackgroundService
{
    private const int BatchSize = 1_000;
    private static readonly TimeSpan RunInterval = TimeSpan.FromHours(24);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        do
        {
            try
            {
                await CleanupOnceAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception exception)
            {
                logger.LogError("Auth event retention failed ({ExceptionType})", exception.GetType().Name);
            }

            try
            {
                await Task.Delay(RunInterval, clock, stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        } while (!stoppingToken.IsCancellationRequested);
    }

    public async Task<int> CleanupOnceAsync(CancellationToken cancellationToken = default)
    {
        var configuredDays = configuration["Retention:AuthEventDays"];
        var retentionDays = 30;
        if (configuredDays is not null && (!int.TryParse(configuredDays, out retentionDays) || retentionDays <= 0))
        {
            logger.LogError("Invalid configuration {ConfigurationKey}; expected a positive integer", "Retention:AuthEventDays");
            return 0;
        }

        var cutoff = clock.GetUtcNow().AddDays(-retentionDays);
        var totalDeleted = 0;
        await using var scope = scopeFactory.CreateAsyncScope();
        var db = scope.ServiceProvider.GetRequiredService<AuthDbContext>();

        while (true)
        {
            var deleted = await db.AuthEvents
                .Where(authEvent => authEvent.OccurredAt < cutoff)
                .OrderBy(authEvent => authEvent.OccurredAt)
                .ThenBy(authEvent => authEvent.Id)
                .Take(BatchSize)
                .ExecuteDeleteAsync(cancellationToken);

            totalDeleted += deleted;
            if (deleted < BatchSize) break;
        }

        logger.LogInformation("Auth event retention deleted {DeletedCount} rows", totalDeleted);
        return totalDeleted;
    }
}
