# Deployment

Start with the [guided setup](../README.md#quick-start). Use this reference to configure a server by hand or run it from a script. Run all commands from the project directory. On Windows, use `.\setup.bat` in place of `./setup.sh` for launcher commands.

## Connect an existing Step CA

Choose this mode if you already run Smallstep’s `step-ca`. It can run on the same host, in another Docker project or on a separate server. Have its administrator supply the HTTPS URL, a trusted SHA-256 root fingerprint, and the name and password of a JWK provisioner. Use a hostname that the UI backend container can reach and that matches the Step CA server certificate.

On the CA server, read the fingerprint from a trusted root certificate:

```bash
step certificate fingerprint "$(step path)/certs/root_ca.crt"
```

You can also read the fingerprint from the CA startup logs or use the Smallstep CLI in a container with a trusted copy of the root:

```bash
docker run --rm -i --network none --entrypoint step smallstep/step-cli:0.31.0 certificate fingerprint < root_ca.crt
```

Confirm the fingerprint with the CA administrator when establishing trust for the first time.

If the CA needs a provisioner for Step UI, run the following on the CA server and keep the password for setup.

```bash
step ca provisioner add ui-admin --type=JWK --create
```

The wizard prompts for these values. For a scripted installation, copy [example.env](../example.env) to `.env` and replace the example values. Keep the file private.

```dotenv
CA_URL=https://ca.home:9000
CA_ROOT_FINGERPRINT=your_root_fingerprint_here
PROVISIONER_NAME=ui-admin
PROVISIONER_PASSWORD=your_provisioner_password
```

## Docker Compose secrets

For an existing CA, keep the URL, fingerprint and provisioner name in `.env`. Remove the example password and any plaintext API token. Put the provisioner password and a shared API token in two files outside the checkout, at `../step-ui-secrets/provisioner_password` and `../step-ui-secrets/api_auth_token`. Restrict access to the files while allowing the backend (UID 1000 by default) to read both and the frontend (UID 1001) to read the token.

The [example overlay](../docker-compose.secrets.example.yml) mounts the files and explicitly clears the corresponding direct values. Run from the checkout and include the same overlay on subsequent Compose commands.

```bash
docker compose -f docker-compose.yml -f docker-compose.secrets.example.yml up -d --build
```

For custom mounts, the base Compose file forwards these container paths from `.env`. Setting a path alone does not mount a file.

| Variable | Where to mount it | Purpose |
| --- | --- | --- |
| `PROVISIONER_PASSWORD_FILE` | Backend | Existing CA only. The bundled CA uses its generated connection file. |
| `API_AUTH_TOKEN_FILE` | Backend and frontend | Both services need the same token. Next.js signs short-lived browser tickets on the server. |
| `INITIAL_ADMIN_PASSWORD_FILE` | Backend | Pair with `INITIAL_ADMIN_USERNAME` to bootstrap an empty installation. |
| `OIDC_CLIENT_SECRET_FILE` | Backend | Legacy one-time SSO import. Manage subsequent changes in Settings. |

A nonempty direct value wins, even if a file is configured. Empty or unset direct values allow file lookup. An empty or unset file path preserves the previous defaults, including the frontend's legacy `NEXT_PUBLIC_API_AUTH_TOKEN` fallback. Keep new secrets out of `NEXT_PUBLIC_*` variables.

Only trailing CR and LF bytes are removed from files. Spaces are preserved. An unreadable file or one empty after trimming stops backend startup. If Next.js cannot load the token, `/config` returns HTTP 500 without issuing a ticket. The backend reads files at startup and Next.js reads the token on each request. Recreate both services together when rotating the token. Remove unused bootstrap or import paths when removing their mounts.

`SETTINGS_KEY_FILE` remains a separate path to the settings encryption key. Keep the original key when changing secret mounts.

## Start without the wizard

On a fresh interactive installation the launcher opens the wizard. For a scripted start, prepare `.env` first. The external CA requires the settings above. The bundled CA can start with an empty file.

| UI connection | Existing Step CA | Bundled Step CA |
| --- | --- | --- |
| Loopback HTTP | `./setup.sh --loopback` | `./setup.sh --with-ca --loopback` |
| Loopback HTTPS | `./setup.sh --loopback --https` | `./setup.sh --with-ca --loopback --https` |
| LAN HTTP | `./setup.sh --lan` | `./setup.sh --with-ca --lan` |
| LAN HTTPS | `./setup.sh --lan --https` | `./setup.sh --with-ca --lan --https` |

For LAN access, set `STEP_UI_HOST` to the server's reachable name or IPv4 address and use that address in the browser. With a bundled CA, set `BUNDLED_CA_BIND=127.0.0.1` to keep its own port local while sharing the UI. The UI's protocol choice is separate from the Step CA connection, which uses HTTPS.

LAN HTTP supports local accounts. HTTP sends passwords, sessions and downloads without TLS encryption. Use HTTPS for single sign-on over the network and for one-time terminal downloads.

After an unattended start, run the launcher with the same flags and the `admin` action in a terminal, or [configure an initial administrator](administration.md#accounts-and-single-sign-on) before startup. A noninteractive start with an existing CA and no configuration copies `example.env` to `.env` and exits so you can fill it in.

If you select modes using explicit flags, repeat them for subsequent commands.
A launch without mode flags reuses the wizard's saved Compose files, including
HTTPS if selected. Starting a different
variant removes its deselected optional containers from the same project and
preserves their volumes. Rerun `configure` to change the saved default.

```bash
./setup.sh --https --with-ca status
./setup.sh --https --with-ca logs
./setup.sh --https --with-ca down
```

| Action or option | Effect |
| --- | --- |
| `up` (default) | Build and start the selected stack. |
| `configure` | Select or edit the deployment, save it in `.env`, then start it. |
| `--https` | Run the built-in Caddy HTTPS proxy. |
| `--lan` | Publish the UI on all IPv4 interfaces. Set `STEP_UI_HOST` for unattended use. |
| `--loopback` | Publish the UI on IPv4 loopback. Defaults the browser hostname to `localhost`. |
| `admin` | Create the first UI administrator interactively. |
| `status`, `logs` | Show container status or the last 100 log lines per service. |
| `stop`, `down` | Stop services, or remove their containers and networks while preserving data. |
| `pull`, `up --no-build` | Pull selected release images, or start the locally available images. |
| `--override FILE` | Apply an additional Compose file last. Relative paths start at the project directory. |
| `fingerprint` | Print the CA root fingerprint configured in the running backend. |
| `test-issuance` | Explicitly issue a real test certificate for `test.example.com` and revoke its serial at the selected CA. This diagnostic bypasses the inventory. |

## Direct Docker Compose

After a guided start, Compose reads the saved file selection from `.env`. To start manually, use `docker compose up -d --build` for an external CA over HTTP. For other modes, put `-f docker-compose.yml` after `docker compose`, followed by `-f docker-compose.https.yml` for HTTPS and/or `-f docker-compose.ca.yml` for the bundled CA. Use the same files for subsequent actions. For example, to start a local bundled CA and create the first administrator:

```bash
docker compose -f docker-compose.yml -f docker-compose.ca.yml up -d --build
docker compose -f docker-compose.yml -f docker-compose.ca.yml exec backend ./main admin create --if-missing
```

## Published ports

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
`STEP_UI_BIND_ADDRESS=0.0.0.0`. Only Caddy publishes a UI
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

The frontend reads `API_URL` when its server runs. Set it to the backend URL
as seen by the browser if the deployment needs an explicit override. Use `/` when a reverse proxy serves the UI and API on
the same origin. The local Compose and development defaults use
`http://localhost:8080`. Recreate the frontend container after changing its
environment. The existing `NEXT_PUBLIC_API_URL` setting also works.

## Bundled Step CA container

With `--with-ca`, Docker Compose runs Smallstep’s `smallstep/step-ca` image as the `step-ca` service alongside the UI. On first start, setup creates a root certificate, an intermediate certificate, a JWK provisioner for the UI and an ACME provisioner. It generates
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
**Root CA** includes a QR code linking directly to the pinned root certificate
at `/root.cer` (DER), plus fingerprint-checked installation commands for Debian/Ubuntu,
Arch, Fedora, macOS and Windows. Confirm the fingerprint independently
from the setup terminal before the first installation.

## HTTPS with Caddy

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
pair survives service restarts and temporary CA outages.

In **Settings → HTTPS certificate**, administrators can choose the CA
maximum when known, the CA default, or a custom duration in days. Managed
HTTPS defaults to the bundled provisioner's configured maximum. An external
CA starts with its default lifetime and enforces its own policy on custom
requests. Saving a change queues a replacement. Step UI keeps serving the
current pair until the issuer returns a verified replacement. The section
appears when the browser connects through the built-in Caddy HTTPS proxy
using a certificate managed by Step UI.

The launcher prints the public root's fingerprint and the command to copy
it on the Docker host:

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

### Private CA hostname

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

## Certificate algorithms

The bundled CA image builds Smallstep's ML-DSA implementation from upstream revision `a4f00d0ba02bd40d05218b1a090c2711fb7eeab3` with Go 1.27. The source archive is checksum-pinned in [the CA Dockerfile](../ca/Dockerfile). This revision is newer than the tagged 0.30.2 server. Build the bundled services before using the launcher's offline `--no-build` option.

New bundled installations create an ECDSA P-384 root and intermediate and an ES384 enrollment provisioner. Existing installations retain their CA identity and enrollment keys. Managed HTTPS issues a P-384 service key and rotates an older managed key after startup. The bundled step-ca server also generates a P-384 key for its own HTTPS listener. Caddy offers hybrid X25519MLKEM768 key exchange with TLS 1.3 and supports classical clients.

For a new, private deployment whose clients support ML-DSA signatures in TLS, set the following in `.env` before first boot:

```dotenv
BUNDLED_CA_KEY_TYPE=ml-dsa-65
STEP_UI_TLS_KEY_TYPE=ml-dsa-65
```

The first setting selects the root and intermediate only during initial CA creation. The second selects the managed Caddy certificate and also applies at renewal. Supplied TLS files retain their own algorithms. Clients need TLS signature support as well as X.509 parsing to connect to this panel. Test a new CA in a separate Compose project and distribute its verified public root before moving clients. Keep the existing CA volumes for services that still use the old chain.
