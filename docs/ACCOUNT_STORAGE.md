# Account storage and hosted sign-in

Password hashes, encrypted TOTP seeds and WebAuthn public-key registrations are
stored in the console database. A passkey present in a device password manager
cannot sign in when its corresponding server record has disappeared.

Render Free web services lose local filesystem changes when they redeploy,
restart or spin down. An SQLite database on that filesystem is therefore not
persistent account storage. Recreating a workspace after this loss does not
restore its old TOTP seed or public-key registrations.

## Persistent database configuration

Use a persistent PostgreSQL database and keep `DEMO_APP_SECRET` unchanged.

- `DEMO_DB_URL` takes precedence over `DATABASE_URL`. Replace an existing SQLite
  value; adding `DATABASE_URL` alone will not override it.
- Both `postgres://` and `postgresql://` connection URLs are accepted. Hosted
  PostgreSQL connections require TLS unless their URL explicitly configures it.
- Set `SESSIONLOCK_REQUIRE_DURABLE_AUTH=1` after selecting PostgreSQL to prevent
  an accidental fallback to a new local SQLite database.
- `/health` reports only the account-storage backend and a hosted-local-file
  flag. It never exposes the connection URL, database password or account list.
- A configured integration key already owned by a workspace retains that
  ownership on startup. New bootstrap registrations use
  `SESSIONLOCK_INTEGRATION_TENANT` (default `demo-corp`).

## Recovery and migration

Before replacing a database, preserve any recoverable source database and its
original encryption secret. Migrate account and tenant relationships together;
do not regenerate TOTP seeds or silently reset passwords. A database that has
already been erased cannot be reconstructed from the device's public passkey
listing. Lost records require explicit user enrollment after persistent storage
is configured.

Passkeys are domain-bound. A credential registered for `localhost` must remain
a localhost credential; enroll a separate credential on the Render domain.
Password and TOTP records can retain their meaning after a verified migration,
but the original authenticator encryption key must be preserved.

## Verification before declaring the issue resolved

Verify account creation and enrolled passkey sign-in, then restart the service
and repeat password/TOTP and passkey sign-in. Also confirm that the integration
site remains in its original workspace and the old session-recovery reference
is rejected. The isolated process-restart regression exercises these account,
passkey and connected-session invariants without touching user records.
