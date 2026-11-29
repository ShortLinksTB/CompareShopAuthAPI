using System.Diagnostics;
using Microsoft.Data.SqlClient;
using Testcontainers.MsSql;
using Xunit;

namespace CompareShopAuthAPI.Tests;

[CollectionDefinition("Migration command", DisableParallelization = true)]
public sealed class MigrationCommandCollection : ICollectionFixture<MigrationSqlServerFixture>;

public sealed class MigrationSqlServerFixture : IAsyncLifetime
{
    public MsSqlContainer Sql { get; } = new MsSqlBuilder().Build();

    public async Task InitializeAsync() => await Sql.StartAsync();
    public async Task DisposeAsync() => await Sql.DisposeAsync();
}

[Collection("Migration command")]
public sealed class MigrationCommandTests(MigrationSqlServerFixture fixture)
{

    [Fact]
    public async Task EmptyDatabaseMigratesAndSecondRunSucceeds()
    {
        var connectionString = await CreateDatabaseAsync();

        var first = await RunMigrationAsync(connectionString);
        var second = await RunMigrationAsync(connectionString);

        Assert.Equal(0, first.ExitCode);
        Assert.Contains("completed successfully", first.Output);
        Assert.Equal(0, second.ExitCode);
        Assert.Contains("completed successfully", second.Output);
    }

    [Fact]
    public async Task InvalidConnectionReturnsFailureWithoutPrintingCredentials()
    {
        const string secret = "NeverPrintThisPassword";
        var result = await RunMigrationAsync($"Server=127.0.0.1,1;Database=Missing;User Id=sa;Password={secret};TrustServerCertificate=True;Connect Timeout=1");

        Assert.NotEqual(0, result.ExitCode);
        Assert.DoesNotContain(secret, result.Output);
    }

    [Fact]
    public async Task MissingConnectionReturnsFailure()
    {
        var result = await RunMigrationAsync(null);

        Assert.NotEqual(0, result.ExitCode);
        Assert.Contains("connection is not configured", result.Output);
    }

    [Fact]
    public async Task ExistingApplicationTablesWithoutHistoryAreRejectedWithoutMutation()
    {
        var connectionString = await CreateDatabaseAsync();
        await using (var connection = new SqlConnection(connectionString))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "CREATE TABLE dbo.AspNetUsers (Id nvarchar(450) NOT NULL PRIMARY KEY)";
            await command.ExecuteNonQueryAsync();
        }

        var result = await RunMigrationAsync(connectionString);

        Assert.NotEqual(0, result.ExitCode);
        await using var verify = new SqlConnection(connectionString);
        await verify.OpenAsync();
        await using var check = verify.CreateCommand();
        check.CommandText = "SELECT COUNT(*) FROM sys.tables WHERE name = N'__EFMigrationsHistory'";
        Assert.Equal(0, Convert.ToInt32(await check.ExecuteScalarAsync()));
    }

    [Fact]
    public async Task UnknownMigrationHistoryIsRejected()
    {
        var connectionString = await CreateDatabaseAsync();
        await using (var connection = new SqlConnection(connectionString))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "CREATE TABLE dbo.__EFMigrationsHistory (MigrationId nvarchar(150) NOT NULL PRIMARY KEY, ProductVersion nvarchar(32) NOT NULL); INSERT INTO dbo.__EFMigrationsHistory VALUES (N'99999999999999_ForeignMigration', N'10.0.0')";
            await command.ExecuteNonQueryAsync();
        }

        var result = await RunMigrationAsync(connectionString);
        Assert.NotEqual(0, result.ExitCode);
        Assert.DoesNotContain("ForeignMigration", result.Output);
    }

    [Fact]
    public async Task IncompleteSchemaWithMigrationHistoryIsRejected()
    {
        var connectionString = await CreateDatabaseAsync();
        await using (var connection = new SqlConnection(connectionString))
        {
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "CREATE TABLE dbo.__EFMigrationsHistory (MigrationId nvarchar(150) NOT NULL PRIMARY KEY, ProductVersion nvarchar(32) NOT NULL); INSERT INTO dbo.__EFMigrationsHistory VALUES (N'20261111143321_InitialAuthSchema', N'10.0.15')";
            await command.ExecuteNonQueryAsync();
        }

        var result = await RunMigrationAsync(connectionString);
        Assert.NotEqual(0, result.ExitCode);
    }

    private async Task<string> CreateDatabaseAsync()
    {
        var databaseName = $"AuthMigration_{Guid.NewGuid():N}";
        await using var connection = new SqlConnection(fixture.Sql.GetConnectionString());
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = $"CREATE DATABASE [{databaseName}]";
        await command.ExecuteNonQueryAsync();
        var builder = new SqlConnectionStringBuilder(fixture.Sql.GetConnectionString()) { InitialCatalog = databaseName };
        return builder.ConnectionString;
    }

    private static async Task<(int ExitCode, string Output)> RunMigrationAsync(string? connectionString)
    {
        var assemblyPath = typeof(Program).Assembly.Location;
        var start = new ProcessStartInfo("dotnet")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false
        };
        start.ArgumentList.Add(assemblyPath);
        start.ArgumentList.Add("--migrate-only");
        start.Environment.Remove("ConnectionStrings__Auth");
        if (connectionString is not null)
            start.Environment["ConnectionStrings__Auth"] = connectionString;

        using var process = Process.Start(start) ?? throw new InvalidOperationException("Could not start migration process.");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromMinutes(2));
        return (process.ExitCode, await stdout + await stderr);
    }
}
