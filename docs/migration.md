# Migration

## Before switching to one image

Keep 3.x running until you have a verified backup and a migration plan. For a 3.3.0 preview, follow the [standalone transition](online.md#existing-installations) with the matching local build. The launcher procedure below is archived and uses different storage. Test with separate copies and a disposable CA. The launchers stop on old services, live containers and retired variables. Inspect shell exports, .env, COMPOSE_FILE and site overrides. Direct Compose bypasses launcher checks.

| Old | New |
| --- | --- |
| frontend and backend | step-ui, internal port 8080 |
| STEP_UI_FRONTEND_IMAGE and STEP_UI_BACKEND_IMAGE | `x-ui` in standalone Compose, STEP_UI_IMAGE in the launcher |
| STEP_UI_API_PORT | STEP_UI_PORT for HTTP, STEP_UI_HTTPS_PORT for HTTPS |
| API_URL, NEXT_PUBLIC_API_URL and INTERNAL_BACKEND_URL | /api on the panel origin, STEP_UI_ORIGIN for the public address |

For example, move a test client from http://localhost:8080/api/certs to http://localhost:3000/api/certs. Check integrations and firewall rules before removing old settings. Preserve the matching database and settings key. Never point a new empty volume at an existing CA by mistake. For compatible single-image versions see [update and rollback](operations.md#update-only-the-application-and-roll-back).

## Rehearse on isolated copies

**Archived launcher rehearsal only.** Do not run these commands against the standalone project. Use the packaged Linux image with Docker Compose and Python 3 on the operator computer. No local Go or Node installation is needed. The package supplies the local commands `step-ui doctor` and `step-ui migrate`. Run them through the launchers below. They do not expose a restore API.

* For a **new** installation only, run `bash setup.sh new` or `setup.bat new` in a clean directory and type `NEW`. Enter cancels. For an unattended first installation with a prepared configuration, explicitly request `--no-build new`. Only the one-shot initializer receives permission to create a database. Servers always restart. A pending reservation, lost files or an uncertain history requires recovery of the complete set. Never use new to recover an existing installation.
* For **4.x restart**, keep the original project, inventory, key and issuer. Leave migration inputs unset. Use `configure` only to edit an existing verified installation. With the panel stopped and original CA available (see [restart](operations.md)), run `bash setup.sh doctor`, then `bash setup.sh up`. Use the same mode flags and override on both commands. Startup rechecks the live issuer, the project, schema 400, protected settings and journal before opening the inventory for writes.
* For **3.x**, use the procedure below. A regular start rejects an unversioned inventory. Do not run the wizard on a source installation. Compose alone can create directories, networks, volumes or start initialization services before the application can check them. It bypasses launcher reservations and checks for retired services and conflicting mounts. Keep the installation image defaults and only run trusted Compose files.

### Before downtime

Record the Compose project name, release, exact image IDs, rendered service and volume names, mount destinations, process UID/GID, browser origin, CA URL, independently trusted root SHA-256, and one known certificate ID and full decimal serial. Compare the CA's own root and signing records with the inventory. Protect this record and the old configuration separately. Do not paste rendered configuration or secrets into logs. Verify the OIDC provider registration **and stored Settings** use the final panel origin plus `/api/auth/oidc/callback`. Existing stored settings take precedence over environment changes. Arrange access through a local administrator. Disable external alert delivery for the rehearsal.

The accepted source layouts are the stock SQLite schemas created by 3.0.0, 3.1.0, 3.1.1, 3.2.0 and 3.3.0. The first three have identical layouts. Verify the exact version from the original image independently. Modified, partially initialized, fork and unknown layouts stop here. Earlier releases cannot supply missing historical signing evidence. Do not invent journal entries or adopt an unbound journal. Read [signing operations](signing-operations.md) before proceeding.

### Stop, copy and verify

1. Drain requests, save open bundles and collect single-use files. Resolve pending cases against independent CA records. Stop all panel writers including other containers, native processes, scheduled jobs and old backends. Record the time. Preserve the stopped source. Never remove volumes. A process using a different locking protocol may be idle during a check. Use a separate working copy inaccessible to it.
2. Capture the source ID on the **original stopped** inventory, before making copies. Mount its release directory with the original VERSION and use the exact project and numeric process identity. For an external key add a read-only mount and pass its container path as SETTINGS_KEY_FILE. Store the result privately and independently of the copies. For example, with a bundled key and an already verified local image, run

```sh
docker run --rm --pull never --network none --user "$STEP_UI_UID:$STEP_UI_GID" \
  --mount "type=bind,src=$ORIGINAL_DATA,dst=/source,readonly" \
  --mount "type=bind,src=$ORIGINAL_RELEASE,dst=/release,readonly" \
  -e STEP_UI_PROJECT="$ORIGINAL_PROJECT" "$STEP_UI_IMAGE" step-ui identify
```

The digest binds release, project, key, names, modes, numeric ownership and bytes. It cannot authenticate a misidentified original, two byte-identical installations, or operator declarations. Verify project and release against the original Compose labels and images even for an empty inventory. Stop if that record is unavailable. Take a consistent offline snapshot. Include **all** data files, SQLite WAL, SHM and rollback journal if present, hidden markers, settings.key or the original external SETTINGS_KEY_FILE, .env, overrides, old images, custom trust and OIDC files. Stop the bundled CA for a coordinated copy of ca-state, ca-client and ca-ui-data. Copy the separate ca-root-key escrow on its own, as described in operations.md#root-key-escrow, and never into the ordinary backup set. Include proxy-certs or both supplied TLS files. For an external issuer arrange its independent snapshot and event ledger. Preserve numeric UID, GID and modes. Test restoration into empty isolated storage. Keep the original and a second backup offline.
3. In a separate isolated Compose environment use the original project name. Provide a separate, pre-created, empty writable destination at /app/data with DB_PATH=/app/data/certs.db. Mount two independent complete copies at /source and /backup read-only. Use volume nocopy for empty named volumes. Move any nonstandard source path and matching sidecars together on the copy. Set STEP_UI_UID and STEP_UI_GID to the owner. Never share a volume with a live installation. For bundled mode map the restored volumes consistently across init-data, init-ca, step-ca and step-ui. Keep the same issuer and its current storage. Start only the verified existing issuer without dependencies if stopped. Keep panel and proxy stopped. Never use an empty CA volume.
#### Preserve HTTPS before migration

Record the old project, resolved Compose overlays, host, port and exact callback before stopping. Keep the public chain, root SHA-256, leaf serial and independent CA event count. For a stopped managed source, examine its read-only copy with `openssl x509 -in leaf/site.pem -noout -serial -fingerprint -sha256` and `openssl x509 -in leaf/root.crt -noout -fingerprint -sha256`. Protect private keys. Do not copy a running volume. Preserve the mode file, the entire leaf directory, ownership and permissions. Missing mode, uncertain legacy auto or a pending signature requires reconciliation. Never bootstrap to repair a missing volume.

Use the verified 4.x image, the original project and original CA client settings. Set the same host and port. With the source mounted **read only** at /managed, run `docker compose run --rm --no-deps --pull never -T step-ui step-ui tls-id` on the isolated copy. Keep the resulting ID independently. For files, also mount the original PEM directory read-only at /supplied for tls-id. Preserve both relative names and permissions, with a regular private key readable only by its owner. The identifier includes the certificate chain and key bytes. Make two independent copies. Mount the working copy read-only at /supplied on both services and the separate backup read-only at /backup-supplied on step-ui for doctor and migrate. Never use hard links. Remove /backup-supplied after migration. A replacement valid for the same name still changes the identity. Restore the complete stopped TLS directory twice using an archive preserving numeric owners, for example `tar --numeric-owner -cpf /private/tls.tar -C /source-tls .` and `tar --numeric-owner -xpf /private/tls.tar -C /working-tls` on isolated storage. Extract again into a separate empty /saved-tls. Compare both copies with the source, including modes and owners.

Select the HTTPS overlay before doctor. Mount /working-tls at /managed **on both init-tls and step-ui**, replacing the original volume, and mount /saved-tls at /backup-tls read-only on step-ui. Use absolute bind paths and disable automatic path creation. Keep /working-tls as permanent storage. Set STEP_UI_TLS_SOURCE_ID to the independent ID for both commands. Compare tls-id, the active leaf serial, root, public chain, callback, Viewer permissions and the issuer event count again after first start and restart, before requesting renewal. Any extra signature blocks a simple return. Remove STEP_UI_TLS_SOURCE_ID together with the other temporary migration inputs.

For 4.x, preserve .step-ui-transport alongside .step-ui-inventory. Network flags reuse the saved overlay. When old auto cannot establish the previous transport, confirm it from the original project before explicitly setting off for HTTP or restoring the HTTPS overlay. To retire verified HTTPS deliberately, stop the panel, archive the complete installation, move the transport record into the offline backup, select off explicitly and remove the HTTPS overlay. Do not do this to recover a missing or inconsistent TLS identity.

4. Add a temporary override to the **new** configuration. Supply values from the independent record. Use `empty` only for a confirmed empty certificate list. Keep the external key mounted separately at its configured path and mount a second copy named `saved` under /backup-keys if applicable. Replace the example paths. Use read-only mounts without automatic directory creation.

```yaml
services:
  step-ui:
    environment:
      STEP_UI_SOURCE: "3.3.0"
      STEP_UI_SOURCE_ID: "${ORIGINAL_SOURCE_ID:?required}"
      STEP_UI_EXPECTED_PROJECT: "${ORIGINAL_PROJECT:?required}"
      STEP_UI_TRUSTED_ROOT: "${ORIGINAL_ROOT:?required}"
      STEP_UI_KNOWN_RECORD: "${ORIGINAL_ID:?required}/${FULL_SERIAL:?required}"
    volumes:
      - type: bind
        source: ./stopped-source/data
        target: /source
        read_only: true
        bind:
          create_host_path: false
      - type: bind
        source: ./stopped-backup/data
        target: /backup
        read_only: true
        bind:
          create_host_path: false
```

5. Run the two commands separately. Include all existing mode flags, for example `--https` with an external CA, before `--override`. On Windows replace `bash setup.sh` with `setup.bat`. Use a single combined override if the site already needs one.

```sh
bash setup.sh --override migration.yml doctor
bash setup.sh --override migration.yml migrate
```

A successful doctor checks a private SQLite copy including committed WAL data. It does not import records. The migration repeats the checks and checks both inputs against the original digest. It works on a private copy and publishes to the empty destination with an incomplete marker. Both inputs must match the original numeric owners, groups and modes, including any root-owned bootstrap marker. Leave them unchanged. New files in the private copy and destination belong to the service UID and GID. The process umask may restrict their modes. The marker contents are retained. Never expose the destination to old writers. Provide temporary space for the inventory and SQLite copies. It commits schema, version and protected identity together. If no encrypted value exists in 3.x, the database cannot prove the old key independently. Check the original backup and key provenance. Never infer historical CA ownership from a newly configured fingerprint. Keep writes stopped if that evidence is missing.

6. Remove the temporary inputs and backup mounts. Retain the same working inventory and permanent settings. Run `doctor` again, then `up`. Record the interval through successful login. Check admin and Viewer access, OIDC return, alert settings and history, archive, IDs, serials, files, owners, audit and signing cases. Verify HTTPS name and trust chain. Do not perform test issuance on a production CA. After interruption keep the failed working copy. If restart checks accept schema 400, do not migrate again. Otherwise restore a fresh copy from the verified set before retrying. Never repeat an uncertain signing request.

### Return boundary

Stop 4.x, preserve the **newer** complete set and journal, and compare the two stopped data copies with `python3 scripts/check-return.py BEFORE_DATA AFTER_DATA BEFORE_EVIDENCE AFTER_EVIDENCE`. Each evidence directory must contain separate, nonempty files named `issuer` and `access`. Use independent, consistent ledger snapshots covering all issuance, revocation and access changes including identity-provider events. Exclude routine health checks. The command checks byte equality and retained sessions. Only new login sessions and login audit entries may be added. It cannot prove the evidence is authentic or complete. Exit 2 means invalid or missing input. Exit 1 reports detected differences. Both block return. A zero exit still requires an independent comparison of issuance, revocation, provisioning, session revocation, identity-provider membership and access events since the snapshot. Include new audit entries and any other writers using the issuer. A later change or missing evidence means **keep writes stopped**. Retain the newer CA and journal, reconcile by operation ID and full serial, and do not restore access, repeat signing or rewind the CA.

Only after confirming no divergence, restore the original complete set in a clean isolated location with the previous images, project, mounts, keys and configuration. Keep the same running issuer and its latest state. Never start 3.x on a migrated database. Verify the original issuer, login, Viewer restrictions, protected settings, history, records and files again before allowing writes. A panel backup cannot undo issuance or revocation.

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
   both the UI and the API (default port 3000). Limit access to trusted
   clients with network rules or a VPN. With the HTTPS overlay, leave the
   backend port unpublished and restrict access through your own
   reverse proxy, including `/api/*`. Check custom port mappings and firewall
   rules. Verify from an untrusted network that direct access is blocked.
2. **Remove the old settings** from both services, shell exports, dotenv
   files, Compose overrides, build environments and deployment settings.
   Check `API_AUTH_TOKEN`, `API_AUTH_TOKEN_FILE`, `NEXT_PUBLIC_API_AUTH_TOKEN`
   and `NEXT_PUBLIC_API_AUTH_TOKEN_FILE`. Remove the `api_auth_token` secret
   declaration and mounts. If you used `docker-compose.secrets.example.yml`,
   change your file list to [docker-compose.provisioner.example.yml](../scripts/distribution/legacy/docker-compose.provisioner.example.yml).
   Keep the provisioner password, settings key and other secrets. Stop sending
   the shared Authorization header. One-time terminal downloads and Step CA
   tokens are independent and unchanged.
3. Verify that only the intended browser address is reachable. The application rejects nonempty retired token settings, including file variants. Check your overrides before starting.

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
