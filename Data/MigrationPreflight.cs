using Microsoft.EntityFrameworkCore;

namespace CompareShopAuthAPI.Data;

/// <summary>Rejects database states where EF migration history cannot safely establish ownership.</summary>
public static class MigrationPreflight
{
    private static readonly string[] ApplicationTables =
    [
        "AspNetRoles", "AspNetUsers", "AspNetRoleClaims", "AspNetUserClaims",
        "AspNetUserLogins", "AspNetUserRoles", "AspNetUserTokens", "AuthEvents",
        "EmailOutbox", "EmailVerifications", "PasswordResetGrants", "PasswordResetPins",
        "RefreshSessions", "ThrottleBuckets"
    ];

    public static async Task ValidateAsync(AuthDbContext db, CancellationToken cancellationToken = default)
    {
        var applied = (await db.Database.GetAppliedMigrationsAsync(cancellationToken)).ToArray();
        var known = db.Database.GetMigrations().ToArray();

        if (applied.Length > known.Length || !known.Take(applied.Length).SequenceEqual(applied, StringComparer.Ordinal))
            throw new InvalidOperationException("Migration history is not a valid prefix of this service's migrations.");

        var connection = db.Database.GetDbConnection();
        var openedHere = connection.State != System.Data.ConnectionState.Open;
        if (openedHere)
            await db.Database.OpenConnectionAsync(cancellationToken);

        try
        {
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM sys.tables WHERE schema_id = SCHEMA_ID(N'dbo') AND name IN (" +
                string.Join(",", ApplicationTables.Select((_, i) => $"@table{i}")) + ")";
            for (var i = 0; i < ApplicationTables.Length; i++)
            {
                var parameter = command.CreateParameter();
                parameter.ParameterName = $"@table{i}";
                parameter.Value = ApplicationTables[i];
                command.Parameters.Add(parameter);
            }

            var existingTables = Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken));
            if (applied.Length == 0 && existingTables > 0)
                throw new InvalidOperationException("Application tables exist without migration history.");

            if (applied.Length > 0 && existingTables != ApplicationTables.Length)
                throw new InvalidOperationException("Database schema does not match its migration history.");
        }
        finally
        {
            if (openedHere)
                await db.Database.CloseConnectionAsync();
        }
    }
}
