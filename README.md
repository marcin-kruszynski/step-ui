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

- Docker and Docker Compose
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

### Optional HTTPS

For production or trusted internal deployments, Step UI can be served over HTTPS using the included Caddy reverse-proxy configuration. The default Docker Compose configuration remains HTTP-only for simple local deployments.

1. Create a DNS record for the hostname that will serve Step UI. Replace `step-ui.example.com` below with the actual DNS hostname for your Step UI installation.

2. Create a `tls` directory and provide the server certificate chain and private key:

       mkdir -p tls
       cp /path/to/fullchain.pem tls/cert.pem
       cp /path/to/privkey.pem tls/privkey.pem
       chmod 600 tls/privkey.pem

   `tls/cert.pem` should contain the server certificate followed by any intermediate certificates required by clients.

3. Set the public hostname and start Step UI with the HTTPS overlay:

       export STEP_UI_HOST=step-ui.example.com
       ./step-ui-compose.sh up -d --build
       ./step-ui-compose.sh exec backend ./main admin create

4. Open `https://step-ui.example.com` and sign in. For existing accounts, skip
   administrator creation. The wrapper uses the HTTPS, private-network and image
   tag overlays. The allowed browser origin defaults to `https://${STEP_UI_HOST}`.
   Set `STEP_UI_ORIGIN` explicitly when exposing a nonstandard HTTPS port.

   If Docker reports a subnet overlap, set `STEP_UI_PROXY_PREFIX` to the first three
   octets of an unused private IPv4 range (default `10.241.10`). Existing fork
   deployments can keep their previous network with `STEP_UI_PROXY_PREFIX=172.30.50`. The stack
   reserves the first /29 and assigns its .2 address exclusively to Caddy.
   `STEP_UI_HTTPS_BIND` selects the published address and port (default `443`).

   The optional `compose.ca-dns.yaml` accepts `STEP_CA_HOST` and `STEP_CA_IP` if
   Docker needs an explicit CA DNS entry. The release and rollback overlays
   accept operator-provided image references. For rollback, restore a matching
   database backup as well as the previous images.

In HTTPS mode, Caddy is the only browser-facing service. It listens on port 443 and proxies `/api/*` and `/health` to the backend while sending all other requests to the frontend. The frontend and backend are not published directly to the host.

HTTPS also provides the secure browser context required for features such as clipboard access and secure certificate-bundle downloads.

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
