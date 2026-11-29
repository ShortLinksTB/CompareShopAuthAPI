# CompareShopAuthAPI

Dedicated authentication API for CompareShopUI customers. The application uses ASP.NET Core Identity with PBKDF2-HMAC-SHA256 (310,000 iterations), SQL Server persistence, RS256 access tokens and hashed refresh/reset/verification credentials.

## Configuration

Supply configuration through the environment or the deployment Secret. Do not commit key material or connection credentials.

- `ConnectionStrings__Auth`: dedicated `CompareShopAuth` database connection.
- `Jwt__PrivateKeyPem` or `Jwt__PrivateKeyPath`, `Jwt__KeyId`, `Jwt__Issuer`, `Jwt__Audience`; optional `Jwt__PreviousPublicKeyPem` and `Jwt__PreviousKeyId` keep the prior signing key verifiable during rotation.
- `Outbox__EncryptionKey`: base64 encoded 256-bit AES-GCM key.
- `Pin__Pepper` and `Throttle__HashKey`: independent random secrets used to hash reset PINs and throttle identifiers.
- `RabbitMQ__Host`, `RabbitMQ__Username`, `RabbitMQ__Password`: service-scoped publisher credentials supplied through deployment Secret references. AuthAPI publishes persistent versioned requests to exchange `email-send-requests-publisher` with routing key `email-send-requests`; the EmailAPI-owned queue is provisioned and bound by EmailAPI infrastructure.
- `Cors__UiOrigin` and `CompareShopUI__BaseUrl`: the exact UI origin and configured link base.
- `Turnstile__Enabled`, `Turnstile__Secret`, and `Turnstile__AllowedHostnames`. The `example.com` test hostname exists only in Development configuration. `Turnstile__AllowUnavailableInDev` defaults to false and only bypasses siteverify transport failures in Development.
- `SecurityTiming__MinimumDurationMs` (default `250`) and `SecurityTiming__JitterMs` (default `25`) pad register, login, and forgot-password responses to reduce account-enumeration timing differences.

The app does not run schema changes at normal startup. `Database__ApplyMigrations` is currently not read by the application and does not enable migrations. Apply the checked-in EF migrations once with the dedicated migration mode, then run the API with its least-privilege runtime database credential:

```sh
ConnectionStrings__Auth='<SQL Server connection string>' dotnet CompareShopAuthAPI.dll --migrate-only
```

The command logs start, success, or a redacted failure and exits with `0` on success (including when already current), or a non-zero code on configuration, connection, migration-history, incomplete-table-set, or migration failure. Its runtime check verifies the migration history is a prefix of this service's migrations and checks that an existing schema has the expected application tables. It does not start the web server or hosted services. Use a migration identity with DDL permissions only for this one-time command; do not give that identity to the long-running API. Keep the connection string in the deployment Secret/environment and never pass or log it in shared logs.

Before targeting an existing database, take a backup and perform a read-only preflight: record the complete `__EFMigrationsHistory` (`MigrationId`, `ProductVersion`), compare the AuthDbContext tables/columns/indexes to the checked-in migration state, and record the terminal status/log of the `compareshop-auth-api-migration-retry` Job. The repository contains these migrations in order: `20261111143321_InitialAuthSchema`, `20261111145057_AddOutboxDeadLetter`, and `20261111145948_AddTokenLifecycleIndexes`. No Job log or live database history was available while preparing this change, so the actual dev database state and the prior Job result remain unverified; do not use `--migrate-only` against dev until that read-only evidence is reviewed. The command fails closed for an invalid migration history, application tables without history, or an incomplete schema; reconcile such a database under an approved recovery plan rather than editing migration history automatically.

## Auth routes

The `/api/v1/auth` group provides register, verify-email, resend-verification, login, refresh, logout, forgot-password, verify-reset-code, reset-password, change-password, and me routes. Refresh credentials are rotated opaque values in the `__Secure-CS-Refresh` HttpOnly cookie. The public signing keys are exposed at `/.well-known/jwks.json` and `/api/v1/auth/jwks`.

Forgot-password issues a six-digit PIN that expires after ten minutes. Five failed attempts invalidate it; a new request replaces the old PIN. A valid PIN exchanges for a five-minute, single-use reset token. Public email responses remain generic.
