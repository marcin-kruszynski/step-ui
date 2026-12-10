# Step-CA Web UI

A modern web interface for managing certificates with Smallstep Step-CA.

## Features

- Issue certificates with custom SANs
- Sign CSRs
- Certificate inventory management
- Download certificates in various formats (PEM, PFX)
- Audit logging
- Modern, responsive UI

## Prerequisites

- Docker with the Compose plugin (`docker compose`). The HTTPS file uses
  `!reset` to remove the local port mappings.
- A running Step-CA instance
- Step-CA provisioner credentials

## Configuration

### 1. Get the CA Root Fingerprint

The CA root fingerprint is required for secure communication with Step-CA. You can obtain it in several ways:

**Option A: From the Step-CA server directly**
```bash
# SSH into your Step-CA server and run:
step certificate fingerprint $(step path)/certs/root_ca.crt
```

**Option B: From the Step-CA logs**
When Step-CA starts, it prints the root fingerprint in the logs. Look for a line like:
```
Root fingerprint: 1a2b3c4d5e6f7g8h9i0j1k2l3m4n5o6p7q8r9s0t1u2v3w4x5y6z7a8b9c0d1e2f
```

**From a trusted copy of the root certificate**

```bash
./get-ca-fingerprint.sh /path/to/root_ca.crt
```

For a CA whose TLS endpoint is already trusted by the host, the helper also
accepts its HTTPS URL. Confirm the fingerprint with the CA administrator when
establishing trust for the first time.

### 2. Create Environment File

Create a `.env` file in the project root with your Step-CA configuration:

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
as seen by the browser. Use `/` when a reverse proxy serves the UI and API on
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

Create `.env` from `example.env` and fill in the CA URL, root fingerprint
and provisioner credentials. From the project directory, run:

```bash
docker compose up -d --build
docker compose exec backend ./main admin create
```

The second command prompts in the terminal for the first administrator's name
and password. Open `http://localhost:3000` and sign in. To recover access to
an existing account, run `docker compose exec backend ./main admin reset-password`.
Resetting the password invalidates the account's existing sessions.

`./setup.sh` (or `setup.bat` on Windows) also starts the local stack.
The local UI and API bind to loopback. Keep the same hostname in both URLs
so the browser can use its secure, host-only session cookie. If you change
the UI address, set `STEP_UI_ORIGIN` to the exact browser origin, including
the port. HTTP is supported for localhost and loopback IPs. Use HTTPS for a
network deployment.

The database stays in `./data/certs.db`. Compose initializes a new data
directory for the backend's UID and GID (1000 by default). For an existing
directory owned by another user, set `STEP_UI_UID` and `STEP_UI_GID` to
the IDs that have write access. Back up the database before upgrading.

### HTTPS with Caddy

The local stack uses `docker-compose.yml`. Adding `docker-compose.https.yml`
publishes only Caddy's HTTPS port. Caddy routes `/api/*` and `/health` to the
backend and everything else to the frontend. The backend trusts Caddy's
reserved address when applying the per-client login limit.

1. Point the UI hostname at the host running Docker. Set `STEP_UI_HOST` in
   `.env`, for example `STEP_UI_HOST=step-ui.example.com`.
2. Put the server certificate followed by its intermediates in `tls/cert.pem`
   and its private key in `tls/privkey.pem`. Restrict access to the private key
   (for example, `chmod 600 tls/privkey.pem` on Linux).
3. Start the stack. For a new database, create the first administrator after startup.

   ```bash
   ./step-ui-compose.sh up -d --build
   ./step-ui-compose.sh exec backend ./main admin create
   ```

Open `https://step-ui.example.com` using your configured hostname. The wrapper
is a shortcut for `docker compose -f docker-compose.yml -f docker-compose.https.yml`
and accepts the same arguments. Both commands use the same SQLite directory
and Compose services.

| HTTPS setting | Default | When to change it |
| --- | --- | --- |
| `STEP_UI_HTTPS_BIND` | `443` | Change the published port or interface, e.g. `127.0.0.1:8443`. |
| `STEP_UI_ORIGIN` | `https://${STEP_UI_HOST}` | Set the exact browser origin when the public HTTPS port differs from 443. |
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

The default local Compose command loads this override automatically. For HTTPS,
include it after the two deployment files each time, for example
`./step-ui-compose.sh -f docker-compose.override.yml up -d --build`.

#### Prebuilt releases and rollback

For a registry release, set `STEP_UI_BACKEND_IMAGE`, `STEP_UI_FRONTEND_IMAGE`
and `STEP_UI_CADDY_IMAGE` in `.env` to the desired image references. Prefer
immutable digests for releases. The HTTPS defaults are `step-ui-backend:latest`,
`step-ui-frontend:latest` and `caddy:2-alpine`. Pull the images before starting
the release.

```bash
./step-ui-compose.sh pull
./step-ui-compose.sh up -d --no-build --pull never
```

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
    container=$(./step-ui-compose.sh ps -q "$service")
    image=$(docker inspect --format '{{.Image}}' "$container")
    docker image tag "$image" "step-ui-rollback/$service:$tag"
  done
  ./step-ui-compose.sh stop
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
./step-ui-compose.sh up -d --no-build --pull never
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

## Usage

### Issue a Certificate

1. Navigate to "Issue Certificate" in the navigation menu
2. Enter the Common Name (CN) and any Subject Alternative Names (SANs)
3. Set the validity period
4. Choose the download format (PEM or PFX)
5. Click "Issue Certificate"
6. Download the certificate bundle and save the key before leaving the page.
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
port bindings and proxy network with Docker Compose.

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
- Create the administrator account using the local CLI. The API requires a session and checks the origin of browser writes.

## License

MIT

## Contributing

Contributions are welcome! Please open an issue or submit a pull request.
