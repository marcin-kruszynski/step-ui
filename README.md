# Step-CA Web UI

A modern web interface for managing certificates with Smallstep Step-CA.

## Start Step UI

Use `./setup.sh configure` on Linux or macOS and `.\setup.bat configure` on
Windows. Docker with Compose is the only host dependency. The wizard asks where
your CA runs, who should be able to connect, which ports to publish and how to
obtain the HTTPS certificate. Press Enter to accept a default. After you confirm,
it saves the choices in `.env`, starts the services and prompts for the first UI
administrator. A fresh interactive `./setup.sh` also opens the wizard.

**For a Docker server you access from another machine**, run
`./setup.sh --with-ca --lan configure` (Windows: `.\setup.bat --with-ca --lan configure`).
Enter the server's LAN IP or a DNS name that resolves to it, for example
`192.168.1.50`. With the defaults, Step CA issues the certificate for that
address, Caddy serves the panel at `https://192.168.1.50`, and the CA port
stays local. Install the [verified public root](#start-step-ui-with-its-own-ca)
on each client so its browser trusts the panel.

Run `./setup.sh status`, `./setup.sh down` or `./setup.sh` to manage that saved
selection. Run `configure` again to change it. For scripted starts, explicit
mode flags select the following combinations:

| UI connection | Certificate authority | Command |
| --- | --- | --- |
| HTTP | Existing CA | `./setup.sh` (default for a fresh configuration) |
| HTTP | Bundled CA | `./setup.sh --with-ca` |
| HTTPS | Existing CA | `./setup.sh --https` |
| HTTPS | Bundled CA | `./setup.sh --https --with-ca` |

For unattended use with an existing CA, supply the [CA settings](#configuration)
in advance. If missing, the noninteractive default start copies `example.env`
to `.env` for you to fill in. Use the `admin` action in a terminal to create
the first administrator after an unattended start.

If you select modes using explicit flags, repeat them for subsequent commands.
When manually switching variants, run `down` with the old flags first. The
wizard stops deselected project services for you and preserves their volumes.

```bash
./setup.sh --https --with-ca status
./setup.sh --https --with-ca logs
./setup.sh --https --with-ca down
```

| Action or option | Effect |
| --- | --- |
| `up` (default) | Build and start the selected stack. |
| `configure` | Select or edit the deployment, save it in `.env`, then start it. |
| `--lan` | Select HTTPS and publish it on all IPv4 interfaces. Set `STEP_UI_HOST` for unattended use. |
| `admin` | Create the first UI administrator interactively. |
| `status`, `logs` | Show the selected project's containers or recent logs. |
| `stop`, `down` | Stop services, or remove their containers and networks while preserving data. |
| `pull`, `up --no-build` | Pull selected release images, or start the locally available images. |
| `--override FILE` | Apply an additional Compose file last. Relative paths start at the project directory. |
| `fingerprint` | Print the CA root fingerprint configured in the running backend. |
| `test-issuance` | Explicitly issue a real test certificate for `test.example.com` and revoke its serial at the selected CA. This diagnostic bypasses the inventory. |

### Published ports

Set these in the project's `.env`, then repeat the launch command. A bundled
installation can use a `.env` containing just port settings.

```dotenv
STEP_UI_PORT=3100
STEP_UI_API_PORT=8181
STEP_UI_HTTPS_PORT=8443
BUNDLED_CA_PORT=9100
```

Choose available, distinct ports for services published together. The defaults
are **3000** for HTTP, **8080** for the HTTP API, **443** for HTTPS
and **9000** for the bundled CA. All published ports bind to loopback by
default (`STEP_UI_BIND_ADDRESS=127.0.0.1`). The wizard's LAN option sets
`STEP_UI_BIND_ADDRESS=0.0.0.0` and uses HTTPS. Only Caddy publishes a UI
port in HTTPS mode. The wizard asks separately about sharing the bundled CA.
For a manual configuration, the CA inherits the common address unless
`BUNDLED_CA_BIND` selects a different interface.
The API address and the browser origin used for login follow the published
ports. Internal container ports stay fixed. For an external CA, specify its
port in `CA_URL`.

Explicit `API_URL` (or legacy `NEXT_PUBLIC_API_URL`) and `STEP_UI_ORIGIN`
take precedence where applicable. If an older `.env` contains the sample
`API_URL=http://localhost:8080`, comment it out to follow `STEP_UI_API_PORT`.
`STEP_UI_HTTPS_BIND` overrides both the common address and the HTTPS port.
For example, `STEP_UI_HTTPS_BIND=192.168.1.50:8443` publishes Caddy on one
interface. **Upgrading an existing HTTPS deployment that used Docker's default
wildcard binding?** Choose LAN in the wizard or set an explicit public bind
before restarting to keep access from other machines.

### Start Step UI with its own CA

From the project directory, run:

```bash
./setup.sh --with-ca
```

In a terminal the helper prompts for your first UI administrator's username
and password. Open the printed UI URL (default **http://localhost:3000**), sign in, and choose **Issue Certificate**
with the default lifetime. Future runs reuse your account and CA. Docker with
Compose is the only prerequisite for this mode.

The equivalent commands, also available on Windows and for scripted deployments, are:

```bash
docker compose -f docker-compose.yml -f docker-compose.ca.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.ca.yml exec backend ./main admin create --if-missing
```

Account creation is interactive on the first run. The CA creates its root,
intermediate, a JWK provisioner for the UI and an ACME provisioner. It generates
separate random passwords for its keys and the UI provisioner. The backend
uses the local root fingerprint and reaches the CA at `https://step-ca:9000`.
On the host, the CA listens at **https://localhost:9000**. To obtain the public
root for a client, copy it from the running CA and display the fingerprint
configured in Step UI:

```bash
docker compose -f docker-compose.yml -f docker-compose.ca.yml cp step-ca:/home/step/pki/certs/root_ca.crt ./step-ui-root.crt
./setup.sh --with-ca fingerprint
```

Verify the copied certificate's SHA-256 fingerprint on the client before
trusting it. With the Smallstep CLI, use `step certificate fingerprint ./step-ui-root.crt`.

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

**Optional network access.** By default the CA port is bound to loopback.
If other machines need to contact Step CA directly, enable its separate LAN
prompt. Use a DNS name or IPv4 address they can reach. The corresponding
settings are `BUNDLED_CA_PORT`, `BUNDLED_CA_BIND` and `BUNDLED_CA_HOST`.
The CA initializes with its selected hostname and adds a newly selected name
to its TLS configuration on later starts, preserving its original root.
The bundled CA keeps its keys on the Docker host.

The bundled CA allows certificates issued through Step UI to last up to **365
days** on a new installation. Choosing **CA default** still requests the CA's
normal lifetime (24 hours on a new CA). Use the wizard or set
`BUNDLED_CA_MAX_CERT_DAYS` and rerun setup to change the maximum for this JWK
provisioner. Existing CAs keep their policy until you choose a value. External
CA policies remain under their administrator's control.

The public `/roots.pem` path on the **UI address** serves the configured CA's
root bundle, including rotation roots. Clients only need access to the panel.
Settings includes fingerprint-checked installation commands for Debian/Ubuntu,
Arch, Fedora, macOS and Windows. Confirm the fingerprint independently
from the setup terminal before the first installation.

## Features

- Issue certificates with custom SANs
- Sign CSRs
- Certificate inventory management
- Download certificates in various formats (PEM, PFX)
- Audit logging
- Modern, responsive UI
- Local admin and read-only viewer accounts, with optional OpenID Connect single sign-on
- Expiry notifications through SMTP, webhooks (JSON, ntfy, Discord), Pushover and MQTT
- Runtime configuration, container health checks and build information in Settings

## Prerequisites

- Docker with Compose 2.24.4 or newer. The HTTPS file uses
  `!reset` to remove the local port mappings.
- For the default external-CA mode, a running Step CA and its provisioner credentials.

## Configuration

Use these settings to connect the default UI-only deployment to an existing CA.

### 1. Get the CA Root Fingerprint

The CA root fingerprint is required for secure communication with Step-CA. You can obtain it in several ways:

**Option A: From the Step-CA server directly**
```bash
# SSH into your Step-CA server and run:
step certificate fingerprint "$(step path)/certs/root_ca.crt"
```

**Option B: From the Step-CA logs**
When Step-CA starts, it prints the root fingerprint in the logs. Look for a line like:
```
Root fingerprint: 1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r9s0t1u2v3w4x5y6z7a8b9c0d1e2f
```

**From a trusted copy of the root certificate**

```bash
step certificate fingerprint /path/to/root_ca.crt
```

With Docker and a trusted copy of the root certificate, you can also run the
Smallstep CLI in a container:

```bash
docker run --rm -i --network none --entrypoint step smallstep/step-cli:0.31.0 certificate fingerprint < root_ca.crt
```

Confirm the fingerprint with the CA administrator when establishing trust for the first time.

### 2. Create Environment File

The wizard prompts for these values and masks the provisioner password.
For scripted installations you can also set them in the project's `.env`:

```bash
# Step-CA Configuration
CA_URL=https://ca.home:9000
CA_ROOT_FINGERPRINT=your_root_fingerprint_here
PROVISIONER_NAME=ui-admin
PROVISIONER_PASSWORD=your_provisioner_password
```

**Important:** Replace the values with your actual Step-CA details:
- `CA_URL`: Your Step-CA URL
- `CA_ROOT_FINGERPRINT`: The fingerprint you obtained in step 1
- `PROVISIONER_NAME`: Your provisioner name
- `PROVISIONER_PASSWORD`: Your provisioner password

The frontend reads `API_URL` when its server runs. Set it to the backend URL
as seen by the browser if the deployment needs an explicit override. Use `/` when a reverse proxy serves the UI and API on
the same origin. The local Compose and development defaults use
`http://localhost:8080`. Recreate the frontend container after changing its
environment. The existing `NEXT_PUBLIC_API_URL` setting also works.

### 3. Setup Step-CA Provisioner (if not already done)

If you haven't created a provisioner for the UI yet, run this on your Step-CA server:

```bash
step ca provisioner add ui-admin --type=JWK --create
```

Save the password that's generated - you'll need it for the `PROVISIONER_PASSWORD` in your `.env` file.

## Quick Start

Run the setup wizard and sign in at the printed URL. To use Compose
directly with the saved configuration:

```bash
docker compose up -d --build
docker compose exec backend ./main admin create
```

To recover access to an existing account, run
`docker compose exec backend ./main admin reset-password` with the same
Compose files used to start the stack. Append the username if there are multiple
local administrators. Resetting the password invalidates the
account's existing sessions.

In external-CA mode the database stays in `./data/certs.db`. Compose initializes a new data
directory for the backend's UID and GID (1000 by default). For an existing
directory owned by another user, set `STEP_UI_UID` and `STEP_UI_GID` to
the IDs that have write access. Back up the database before upgrading.

### HTTPS with Caddy

Choose HTTPS in the wizard or run `./setup.sh --https`. The UI host defaults
to `localhost` for local use. For LAN access, use the DNS name or IPv4
address clients will enter in the browser. Caddy serves the UI and API on
one origin. The frontend and backend have no directly published ports.

| `STEP_UI_TLS_MODE` | How Caddy obtains its certificate |
| --- | --- |
| `auto` (default) | Use the existing pair `tls/cert.pem` and `tls/privkey.pem` if present. With neither file present, obtain a certificate from the selected Step CA. An incomplete pair stops startup. |
| `step-ca` | Always obtain the UI certificate from the bundled or external Step CA. The external CA must be reachable from Docker, and its JWK provisioner must be allowed to issue for the requested DNS name or IP. |
| `files` | Use your supplied PEM files. Put the leaf and its intermediates in `tls/cert.pem`, restrict access to `tls/privkey.pem`, and manage renewal yourself. |

With Step CA issuance, the backend checks the CA root fingerprint, the
certificate chain and the UI hostname. It saves the pair in the project's
`proxy-certs` volume. After two thirds of the certificate's lifetime it
requests a replacement. Caddy loads it without a restart. A valid cached
pair survives service restarts and temporary CA outages. The launcher prints
the public root's fingerprint and the command to copy it on the Docker host:

```bash
docker compose cp backend:/managed/leaf/root.crt ./step-ui-root.crt
```

Transfer that public certificate to the client, verify its fingerprint, and
install it as a trusted root for the browser. For an external CA you can
also obtain the public root and fingerprint from its administrator.

Changing the explicit TLS mode in the wizard recreates the affected services.
If you only add or remove a pair while using `auto`, run `down` and start
the same configuration again to reselect the source.

For direct Compose commands, select `-f docker-compose.yml -f docker-compose.https.yml`
and add `-f docker-compose.ca.yml` for the bundled CA. In Bash you can also
pass arguments through the launcher, e.g. `./setup.sh --https -- logs -f backend`.

| HTTPS setting | Default | When to change it |
| --- | --- | --- |
| `STEP_UI_HTTPS_BIND` | `STEP_UI_BIND_ADDRESS:STEP_UI_HTTPS_PORT` | Override the published interface and port, e.g. `127.0.0.1:8443`. |
| `STEP_UI_ORIGIN` | HTTPS hostname and published port | Override it when another reverse proxy changes the browser-facing address. Older prebuilt backends need an explicit origin for nonstandard HTTPS ports. |
| `STEP_UI_PROXY_PREFIX` | `10.241.10` | Choose the first three octets of an unused private IPv4 range if subnets overlap. Existing installations can retain their previous prefix. The stack reserves its first /29 and assigns .2 to Caddy. |

#### Private CA hostname

If the backend needs a static address for the CA, keep the hostname from its
TLS certificate in `CA_URL`. Create a local `docker-compose.override.yml`
(ignored by Git) with the following content and set `STEP_CA_HOST` and
`STEP_CA_IP` in `.env`.

```yaml
services:
  backend:
    extra_hosts:
      - "${STEP_CA_HOST:?Set the CA hostname}:${STEP_CA_IP:?Set the CA address}"
```

The default local Compose command loads this override automatically. To save it
with a guided HTTPS configuration, use
`./setup.sh --https --override docker-compose.override.yml configure`.

#### Prebuilt releases and rollback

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
bundled CA, also keep its pinned Smallstep image, select its overlay and back
up its project volumes as
described in [Start Step UI with its own CA](#start-step-ui-with-its-own-ca).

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
`compose.ca-dns.yaml` with the local override above if needed. If you used
`docker-compose.auth-release.yml` or `docker-compose.rollback.yml`, copy the
image references for the chosen release from `STEP_UI_RELEASE_*_IMAGE` or
`STEP_UI_ROLLBACK_*_IMAGE` into the corresponding `STEP_UI_*_IMAGE` variables.
For an HTTP-only deployment that previously used prebuilt images, set the
backend and frontend `image` fields in your local `docker-compose.override.yml`
and use `docker compose pull` followed by `docker compose up -d --no-build --pull never`.

## Moving from KyleMercer's fork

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
   and the existing `.env`. With Compose, keep the same project using `-p`
   or `COMPOSE_PROJECT_NAME` if necessary. The fork's build project was named
   `step-ui-build`. Existing Dockhand or Portainer stacks can also reuse their
   images' existing configuration with the new images.
3. Keep the browser's HTTPS origin and its registered OIDC redirect URI. Existing
   `CORS_ALLOWED_ORIGIN`, `NEXT_PUBLIC_API_URL` and `API_AUTH_TOKEN` values are
   supported. `STEP_UI_ORIGIN` and `API_URL` take precedence. A reverse proxy on
   the same host can reach the default loopback ports. If the proxy connects over
   a private interface, set `STEP_UI_BIND_ADDRESS` to the address it reaches.
   For a LAN installation previously using plain HTTP, use the HTTPS setup above
   before signing in. HTTP loopback remains available for local use.
4. Start the new images. A v2 or feature-branch database is detected
   automatically. On first upgrade Step UI writes
   `certs.db.before-kyle-upgrade.bak` beside the database before migrating it.
   Users keep their passwords, roles and OIDC identities. Sign in once for a
   fresh session. Migrated multi-user installations keep their 72-hour session lifetime. Upstream and fresh installations use 12 hours. The first successful local login upgrades the stored bcrypt
   hash to Argon2id. Existing upstream sessions continue to use their original
   hashed session records.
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
hexadecimal values. Create the first administrator as described in Quick Start.
A deliberately combined database with conflicting upstream and fork usernames
stops the migration and rolls back the transaction. Resolve the names on a copy
before trying again.

To roll back, stop the new backend and restore the old images, an untouched
pre-upgrade database or the automatic SQLite snapshot, and the matching
settings key. Restore into a clean data directory to avoid mixing older
database files with newer WAL files. A database rollback restores inventory
only. Certificates actually issued or revoked by the CA remain so.

## Accounts, alerts and system information

Administrators can add users, change roles, reset passwords and delete accounts
from Settings. Local administrators and viewers can use **Settings → Change my password**
to change their own password by confirming the current one. This keeps the current
session and signs out their other sessions. SSO users manage their password at their
identity provider. An administrator's password reset signs out all sessions of the
affected account. Viewers can inspect inventory, archived certificates, retained
public PEM and alert status. Certificate and configuration changes require an administrator. The last local
administrator is protected so recovery remains available when the identity
provider is offline. For automated first installation, set
`INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD` (at least 12 characters)
before startup. The values are used only while the account table is empty.

To enable OIDC, open **Settings → Single sign-on**. Register the displayed callback
at the identity provider, enter its issuer URL, client ID and secret, then map
your administrator and viewer groups. Test discovery and enable sign-in. Existing
Authentik installations can keep their group and username claims, scopes and
custom CA trust. The password login stays available. Provider identities use
the issuer and subject together.

Open **Alerts** to enable hourly checks on the local, unarchived inventory.
The default thresholds are 30, 7 and 1 day before expiry, plus expiry itself.
Choose a time zone and add SMTP, a generic/ntfy/Discord webhook, Pushover or
an MQTT broker. Administrators can test a destination or run a check immediately.
Successful channels and historical deliveries are remembered across restarts.
A failed channel can retry without resending to channels that already accepted
the alert. SMTP and MQTT support private CA trust when configured. Back up
`settings.key` together with the database to preserve encrypted credentials.

Both images provide a Docker health check. `./scripts/build.sh` builds using `VERSION`,
the Git revision and the UTC build date as OCI labels and saves the build log
under `logs/`. Its default build project is `step-ui-build`, preserving its original image names. Set `COMPOSE_PROJECT_NAME` to build for a different project. It accepts Compose build arguments and individual service names.
Settings shows the two running image identities and their Go, Node and Next.js
versions. A normal Compose build reads the repository VERSION and base Git
revision and records a UTC build time in each image. Release builds can supply
APP_VERSION, GIT_SHA and BUILD_DATE. Source archives without a Git revision
are identified as such.

An existing optional `API_AUTH_TOKEN` adds a bearer check to the API while
keeping session and browser-origin checks. Configure the token on the backend
and frontend server. The browser receives a short-lived signed value from
`/config`. Deploy both images together when this option is enabled.

## Usage

### Issue a Certificate

1. Navigate to "Issue Certificate" in the navigation menu
2. Enter the Common Name (CN) and any Subject Alternative Names (SANs)
3. Set the validity period
4. Choose the download format (PEM or PFX)
5. Click "Issue Certificate"
6. Download the certificate bundle and save the key before leaving the page.
   The browser can download the ZIP repeatedly while the result is in page memory.
   Its temporary browser URL is released immediately after each click.
7. For a terminal on another machine, open Step UI over HTTPS and leave **Prepare
   a one-time terminal download** selected before issuing. Choose Linux, macOS
   or Windows (PowerShell) under the result and copy the command. The target needs
   curl 7.83+ and must trust the UI's HTTPS certificate. The command contains a
   secret. The backend keeps an encrypted ZIP in memory for five minutes from
   issuance. The first authorized GET consumes it, even if the transfer is
   interrupted. A backend restart also invalidates it. The browser copy remains
   available while the result is open. The inventory can retain only public PEMs.
   PEM includes `privkey.pem`. PFX stores the key inside the password-protected
   `cert.p12`. Optional retention allows later downloads of public certificates
   and intermediate chains.

The default validity comes from the CA policy. Longer periods require a
provisioner that allows them.

### Renew or revoke a certificate

Renewing a server-generated key creates a separate inventory record and
downloads a new PEM bundle. Install the replacement before revoking the old
serial. For a client-managed key, submit a fresh CSR. Revocation is confirmed
by step-ca. With the default passive revocation policy it prevents future
renewals. Immediate rejection by relying clients requires a revocation list
and clients that consult it.

On upgrade, keep a backup of the SQLite database. Records from releases
without serial tracking require manual revocation using the original
certificate. Historical local revocations without a serial appear as
`unverified`. Older forks used both hexadecimal and decimal serials. If a
legacy value contains digits only, Step UI checks the retained public leaf.
Without a matching leaf, the API reports a conflict. An operator
who has verified the encoding against the original certificate can set the
row's `serial_format` to `decimal` or `hex` in SQLite and retry.

### Sign a CSR

1. Navigate to "Sign CSR" in the navigation menu
2. Paste your Certificate Signing Request (CSR) in PEM format
3. Set the validity period
4. Click "Sign CSR"
5. Download the signed certificate

### View Certificate Inventory

1. Navigate to "Inventory" to see all issued certificates
2. View certificate details, status, and expiration dates
3. Filter by status (active, expired, expiring soon)

## Troubleshooting

### Managed HTTPS does not start

Run `./setup.sh logs` with the same mode flags used at startup. The
`init-tls` output identifies an incomplete PEM pair or a LAN binding with
a loopback hostname. For a first Step CA certificate, the backend must reach
`CA_URL`, verify the configured fingerprint and issue for the requested
name or IP using the selected provisioner. If the panel opens with a browser
trust warning, check the address and import the verified public CA root as
described under [HTTPS with Caddy](#https-with-caddy).

### Error: 'step ca token' requires the '--root' flag

This error means the `CA_ROOT_FINGERPRINT` is missing or incorrect in your `.env` file. Follow the configuration steps above to obtain and set the correct fingerprint.

### Error: connection refused

- Verify your Step-CA is running and accessible at the configured `CA_URL`
- Check that the CA_URL is correct in your `.env` file
- Ensure there are no firewall rules blocking access

### Error: unauthorized

- Verify your provisioner name and password are correct
- Ensure the provisioner exists on your Step-CA server
- Check the provisioner hasn't been disabled

## Development

Run `python3 tests/test_compose.py` to check the HTTP and HTTPS configurations,
port bindings and proxy network with Docker Compose. `python3 tests/test_launcher.py`
checks the setup actions and mode flags. Run
`python3 tests/test_wizard.py` for guided configuration and dotenv handling, and
`bash tests/test_bundled_bootstrap.sh` for the one-time initialization and
recovery tests in disposable Docker volumes.

### Backend

Install Go, a C compiler and the Smallstep CLI. The development server and
admin CLI load CA and database settings from the environment or the project's
`.env` file. Relative database paths are resolved from the working directory.

```bash
cd backend
go run ./cmd admin create  # first run only
go run ./cmd
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

## Architecture

- **Frontend**: Next.js 15 with TypeScript, TailwindCSS
- **Backend**: Go with Gin framework
- **Database**: SQLite for certificate metadata and audit logs
- **CA Integration**: Smallstep Step-CA via CLI

## Security Notes

- Keep your `.env` file secure and never commit it to version control
- The provisioner password is sensitive - protect it appropriately
- Consider using Docker secrets for production deployments
- Use the optional HTTPS reverse proxy for production or trusted internal deployments
- Create the first administrator using the local CLI or the first-start bootstrap settings. Protected API routes require a session and check the origin of browser writes.

## License

MIT

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.
