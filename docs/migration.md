# Migration

## API auth token

**Before upgrading either service**, check whether you used the shared API
token, including through the old Docker secrets example. If you never used
it, no token migration is needed.

The old check could limit direct access to the backend, including the login
endpoint. Anyone who could reach the frontend could get a signed browser
ticket from public `/config`. Neither credential replaced a user session.
The shared check and tickets have been removed. Login rate limits, sessions,
roles, CSRF and CORS still apply. CORS cannot block direct API clients.

1. **Restrict access first, while the old check is still active.** With HTTP,
   keep `STEP_UI_BIND_ADDRESS=127.0.0.1` for local use. LAN HTTP publishes
   both the UI and the API (default port 8080). Limit access to trusted
   clients with network rules or a VPN. With the HTTPS overlay, leave the
   backend port unpublished and restrict access through Caddy or your own
   reverse proxy, including `/api/*`. Check custom port mappings and firewall
   rules. Verify from an untrusted network that direct access is blocked.
2. **Remove the old settings** from both services, shell exports, dotenv
   files, Compose overrides, build environments and deployment settings.
   Check `API_AUTH_TOKEN`, `API_AUTH_TOKEN_FILE`, `NEXT_PUBLIC_API_AUTH_TOKEN`
   and `NEXT_PUBLIC_API_AUTH_TOKEN_FILE`. Remove the `api_auth_token` secret
   declaration and mounts. If you used `docker-compose.secrets.example.yml`,
   change your file list to [docker-compose.provisioner.example.yml](../docker-compose.provisioner.example.yml).
   Keep the provisioner password, settings key and other secrets. Stop sending
   the shared Authorization header. One-time terminal downloads and Step CA
   tokens are independent and unchanged.
3. **Rebuild or replace the backend and frontend together** in one maintenance
   window, using the matching Compose files, project name, volumes and mode
   flags. Recreate both containers. Do not mix old images with new Compose
   files. For rollback, restore both old images and their matching configuration
   together and keep the network restrictions.
4. **Verify** that `/config` returns only `apiUrl`. Check that a request to
   `/api/auth/me` without a session returns 401, then sign in and confirm
   that a Viewer can read Inventory and only an administrator can manage users.

Nonempty retired settings stop backend startup. Compose passes only a presence
flag to `init-data` and the backend. If setup stops, check the `init-data` logs
even when using prebuilt images. A frontend build with these settings fails,
and a standalone frontend that receives them at runtime returns HTTP 500 from
`/config` and logs the migration message. Empty settings are ignored.
The checks cannot detect settings dropped by an external deployment tool.

## Migrate from KyleMercer’s fork

This integration includes the fork's v2.0.0 accounts and its later expiry alerts,
certificate status and OIDC settings branches. The default data location is the
same in both projects. You can try the upgrade on a copy before switching your
existing deployment. Kyle's contribution is described in [issue #4](https://github.com/marcin-kruszynski/step-ui/issues/4).

1. Stop the old backend so it finishes its SQLite writes. Keep the old image
   references, Compose project name, proxy configuration and a copy of the
   **entire data directory**, including `settings.key` and any SQLite WAL files.
   If `SETTINGS_KEY_FILE` or `OIDC_CA_FILE` points to a separate mount, keep that
   file and mount it at the same path. For a rehearsal use separate storage and
   disable outbound notification delivery in that environment.
2. Keep the original data bind mount (or point the new deployment at its copy)
   and the existing `.env` after the [token migration](#api-auth-token).
   With Compose, keep the same project using `-p` or `COMPOSE_PROJECT_NAME`
   if necessary. The fork's build project was named
   `step-ui-build`. Existing Dockhand or Portainer stacks can also reuse their
   images' existing configuration with the new images.
3. Keep the browser's HTTPS origin and its registered OIDC redirect URI. Existing
   `CORS_ALLOWED_ORIGIN` and `NEXT_PUBLIC_API_URL` values are supported.
   `STEP_UI_ORIGIN` and `API_URL` take precedence. A reverse proxy on
   the same host can reach the default loopback ports. If the proxy connects over
   a private interface, set `STEP_UI_BIND_ADDRESS` to the address it reaches.
   For LAN HTTP, configure the hostname clients open and sign in with a local
   account. See the [deployment modes](deployment.md#start-without-the-wizard).
4. Start the new images. A v2 or feature-branch database is detected
   automatically. On first upgrade Step UI writes
   `certs.db.before-kyle-upgrade.bak` beside the database before migrating it.
   Users keep their passwords, roles and OIDC identities. Sign in once for a
   fresh session. For local accounts, migrated multi-user installations keep
   their 72-hour session lifetime. Upstream and fresh installations use 12 hours.
   The first successful local login upgrades the stored bcrypt hash to Argon2id.
   Existing upstream local sessions keep their original hashed session records.
   The upgrade ends older SSO sessions once because they lack refresh state.
   Configure [SSO refresh and current groups](administration.md#sso-sessions-and-group-changes)
   before upgrading. The default five minutes is the interval for a silent
   authorization check. It does not shorten or extend the session lifetime.
5. Check Inventory, Settings and Alerts. Certificates, owners, audit events,
   encrypted settings and alert history stay in the database. A previously
   delivered alert resumes at its next threshold. Complete legacy `OIDC_*`
   environment settings are imported once when there is no saved SSO configuration.
   Renewal creates a separately downloadable keypair and a new inventory row.
   Some older fork releases overwrote the prior serial on renewal. Only serials
   present in the source database can be migrated.

For **Kyle's v1.0.0** (before accounts), set `STEP_UI_MIGRATE_FROM=kyle` on
the first start to identify its decimal certificate serials. That release has
no account table to distinguish it from other historic databases that stored
hexadecimal values. With the migrated backend running, use the launcher’s `admin` action with the same mode flags you used to start it.
A deliberately combined database with conflicting upstream and fork usernames
stops the migration and rolls back the transaction. Resolve the names on a copy
before trying again.

To roll back, stop the new backend and restore the old images, an untouched
pre-upgrade database or the automatic SQLite snapshot, and the matching
settings key. Restore into a clean data directory to avoid mixing older
database files with newer WAL files. A database rollback restores inventory
only. Certificates actually issued or revoked by the CA remain so.

### Legacy revocation records

On upgrade, keep a backup of the SQLite database. Records from releases
without serial tracking require manual revocation using the original
certificate. Historical local revocations without a serial appear as
`unverified`. Older forks used both hexadecimal and decimal serials. If a
legacy value contains digits only, Step UI checks the retained public leaf.
Without a matching leaf, the API reports a conflict. An operator
who has verified the encoding against the original certificate can set the
row's `serial_format` to `decimal` or `hex` in SQLite and retry.
