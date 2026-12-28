# Operations and recovery

## Storage and backups

[Compose guide](online.md) · [Automatic transition, including HTTPS](migration.md) · [Update and rollback](#update-only-the-application-and-roll-back)

Stop all writers before taking a consistent private backup. In every current variant the active database, journals and settings key live under `current/store/data` in the project’s `state` volume. Preserve the whole volume including proofs, links and the pre-import `current/store/backup`. Keep separately mounted keys, configuration, secret files, the hidden .step-ui directory, inventory markers, proxy-certs and ./tls. Preserve the original ./data or ca-ui-data including any import link, or the identity volume for a fresh external panel.

For bundled installations retain issuer and client together, plus any original ca-state, ca-client and ca-root-key. Protect escrow separately. It holds the offline root key and imported CA snapshots. Old ca-state may itself contain a root key. Never mount these backups in the live servers. A missing volume, a changed old database or a partial import requires restoring the matching stopped set. A matching root alone cannot establish that revocations are current. Always preserve the volumes when stopping Compose.

## Root key escrow for standalone Compose

Keep the entire `escrow` volume offline in a separate protected backup. It contains `root_ca_key` and `root_ca_key-password` and can contain original issuer and client data. Only the initializer needs this mount. Verify the restored key's public part against the independently trusted root on isolated storage. Never delete or move keys manually to make an import pass.

## Recover an administrator account

With step-ui healthy, to recover access to an existing account, run
`docker compose exec step-ui ./main admin reset-password` with the same
Compose files used to start the stack. Append the username if there are multiple
local administrators. Resetting the password invalidates the
account's existing sessions.

## Update only the application and roll back

Back up the matching stopped set first. Record the current version, CA identity and an inventory record. Ensure the matching replacement image is available locally. Change only the Step UI number on `x-ui` and run `docker compose up -d`. Leave the CA image unchanged.

Check /readyz, sign in through the public address, compare the footer and /api/version and check the original record and CA. Compose allows 85 seconds before forced termination. At 70 seconds the server closes remaining HTTP connections and waits for handlers and workers. A blocked worker may still require forced termination. After interruption check Inventory → Operations and the actual CA before retrying. Never assume a lost reply means no signature.

If verification fails, stop step-ui and keep all writers stopped. Before reverting the UI version, compare the saved inventory and the stopped current inventory with the independent issuer and access records. Check signatures, revocations, pending operations, users, roles, sessions, SSO groups and policy changes since the backup. A matching CA fingerprint alone cannot establish that the state is unchanged. If anything differs, evidence is missing or an operation is unresolved, keep the service stopped and reconcile with the live issuer and access administrator. Never restore revoked access or rewind the CA. Prefer rolling back just the compatible UI image against the current inventory.

For a compatible rollback change only the UI number back and repeat the same command. If recovery requires restoring data, restore a verified matching set in isolation with the original project name after reconciliation. Keep newer records for investigation. Never start a second writer or CA.
