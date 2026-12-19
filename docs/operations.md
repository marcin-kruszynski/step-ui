# Operations and recovery

## Storage and backups

**Stopping and switching modes.** After a guided start, `./setup.sh down`
stops the selected stack and preserves its data. With explicit flags, use the
same flags to stop it. The bundled CA uses its own UI inventory and administrator
account. The external-CA mode continues to use `./data`.

**Persistence and backup.** Keep the same Compose project name across restarts.
Back up the matching `ca-state`, `ca-ui-data` and `ca-client` project volumes
with the stack stopped. They hold the CA keys and issuance database, the UI
database, and the UI provisioner connection, respectively. Protect the backup
because the CA state includes the passwords required for unattended startup. Restore
the volumes together. For managed HTTPS, also protect the `proxy-certs` volume,
which holds the UI server's private key. **`down -v` deletes the bundled PKI and inventory.**

In external-CA mode the database stays in `./data/certs.db`. Compose initializes a new data
directory for the backend's UID and GID (1000 by default). For an existing
directory owned by another user, set `STEP_UI_UID` and `STEP_UI_GID` to
the IDs that have write access. Back up the database before upgrading.

Copy `.env`, supplied TLS files and any separately mounted secrets to protected backup storage. Keep `settings.key` with the database to preserve encrypted alert and SSO credentials.

## Recover an administrator account

To recover access to an existing account, run
`docker compose exec backend ./main admin reset-password` with the same
Compose files used to start the stack. Append the username if there are multiple
local administrators. Resetting the password invalidates the
account's existing sessions.

## Prebuilt HTTPS images and rollback

If you used `API_AUTH_TOKEN`, [migrate the shared token configuration](migration.md#api-auth-token) first. Use matching frontend and backend images and Compose files for both upgrades and rollbacks.

For a registry release, set `STEP_UI_BACKEND_IMAGE`, `STEP_UI_FRONTEND_IMAGE`
and `STEP_UI_CADDY_IMAGE` in `.env` to the desired image references. Prefer
immutable digests for releases. The HTTPS defaults are `step-ui-backend:latest`,
`step-ui-frontend:latest` and `caddy:2-alpine`. Pull the images before starting
the release.

```bash
./setup.sh --https pull
./setup.sh --https up --no-build
```

For a new database, use the `admin` action after starting prebuilt images.
Managed HTTPS requires a backend image built from this version or later.
For an older backend image, select `files` and supply its TLS pair.

The following backup example is for the external-CA deployment. For the
bundled CA, also keep its built step-ca and init-ca images, select its overlay and back
up its project volumes as
described in [Storage and backups](#storage-and-backups).

Before upgrading a local build, save the **running** image IDs under unique
tags while the old containers are still up. In a maintenance window, stop
the services and copy the entire SQLite directory, including any journal
files. Run the backup from the project directory with access to `data`. Store
the backup alongside a protected copy of the matching configuration and TLS files.

```bash
snapshot=$(mktemp -d ../step-ui-backup.XXXXXXXX)
(
  set -eu
  tag=$(basename "$snapshot")
  for service in backend frontend caddy; do
    container=$(./setup.sh --https -- ps -q "$service")
    image=$(docker inspect --format '{{.Image}}' "$container")
    docker image tag "$image" "step-ui-rollback/$service:$tag"
  done
  ./setup.sh --https stop
  cp -a data "$snapshot/data"
)
```

Keep the tagged images and the `busybox:1.37` init image on the host or save
them to a registry or image archive.
To roll back, select the saved tags (or previous digests) using the three
image variables. For a Compose-only change, keep the live database. If the
old release requires the matching database snapshot, stop the stack, move
the current `data` directory aside and restore the saved directory with its
ownership and permissions. With `snapshot` set to the saved directory, start
the selected images.

```bash
tag=$(basename "$snapshot")
export STEP_UI_BACKEND_IMAGE="step-ui-rollback/backend:$tag"
export STEP_UI_FRONTEND_IMAGE="step-ui-rollback/frontend:$tag"
export STEP_UI_CADDY_IMAGE="step-ui-rollback/caddy:$tag"
./setup.sh --https up --no-build
```

Restoring SQLite rewinds the UI inventory and audit history. Reconcile any
certificates issued or revoked by the external CA after the backup.

**Migrating an existing deployment.** Keep the same Compose project name and
`./data` directory. The old network and image-tag settings now live in the
HTTPS file, so remove those extra `-f` arguments or `COMPOSE_FILE` entries.
Deployments that used only the old HTTPS file now use the reserved proxy
subnet as well. Replace the old
`compose.ca-dns.yaml` with the [private CA hostname override](deployment.md#private-ca-hostname) if needed. If you used
`docker-compose.auth-release.yml` or `docker-compose.rollback.yml`, copy the
image references for the chosen release from `STEP_UI_RELEASE_*_IMAGE` or
`STEP_UI_ROLLBACK_*_IMAGE` into the corresponding `STEP_UI_*_IMAGE` variables.
For an HTTP-only deployment that previously used prebuilt images, set the
backend and frontend `image` fields in your local `docker-compose.override.yml`
and use `docker compose pull` followed by `docker compose up -d --no-build --pull never`.

## Troubleshooting

### Managed HTTPS does not start

Run `./setup.sh logs` with the same mode flags used at startup. The
`init-tls` output identifies an incomplete PEM pair or a LAN binding with
a loopback hostname. For a first Step CA certificate, the backend must reach
`CA_URL`, verify the configured fingerprint and issue for the requested
name or IP using the selected provisioner. If the panel opens with a browser
trust warning, check the address and import the verified public CA root as
described under [HTTPS with Caddy](deployment.md#https-with-caddy).

### Error: 'step ca token' requires the '--root' flag

This error means the `CA_ROOT_FINGERPRINT` is missing or incorrect in your `.env` file. Follow the [external CA setup](deployment.md#connect-an-existing-step-ca) to obtain and set the correct fingerprint.

### Error: connection refused

- Verify your Step-CA is running and accessible at the configured `CA_URL`
- Check that the CA_URL is correct in your `.env` file
- Ensure there are no firewall rules blocking access

### Error: unauthorized

- Verify your provisioner name and password are correct
- Ensure the provisioner exists on your Step-CA server
- Check the provisioner hasn't been disabled
