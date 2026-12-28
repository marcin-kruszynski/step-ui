# Deployment

Use [the standalone Compose guide](online.md) for a new installation. For an existing installation use the [automatic transition](online.md#existing-installations), including HTTPS. [External CA only](online.md#i-already-have-a-ca) · [Current storage and recovery](operations.md#storage-and-backups)

<a id="starting-the-current-stack"></a>

## Archived launcher reference

Run these commands only in the original launcher project or complete verified kit. The source templates alone are incomplete. Do not combine these commands or overlays with the standalone Compose file.

<a id="connect-an-existing-step-ca"></a>

For the current panel use [External CA only](online.md#i-already-have-a-ca).

## Legacy launcher with an existing Step CA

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

The wizard prompts for these values. For a scripted installation, copy [example.env](../scripts/distribution/legacy/example.env) to `.env` and replace the example values. Keep the file private.

```dotenv
CA_URL=https://ca.home:9000
CA_ROOT_FINGERPRINT=your_root_fingerprint_here
PROVISIONER_NAME=ui-admin
PROVISIONER_PASSWORD=your_provisioner_password
```

## Docker Compose secrets

**Upgrading from the shared API token or the old secrets example?** Follow the [migration steps](migration.md#api-auth-token) before replacing the services.

For an existing CA, keep the URL, fingerprint and provisioner name in `.env`. Remove the example password. Put the provisioner password in `../step-ui-secrets/provisioner_password` outside the checkout. Restrict access while allowing the backend (UID 1000 by default) to read it.

The [example overlay](../scripts/distribution/legacy/docker-compose.provisioner.example.yml) mounts the file and clears the direct password. Run from the launcher project and include the same overlay on subsequent Compose commands.

```bash
docker compose -f docker-compose.yml -f docker-compose.provisioner.example.yml up -d --no-build --pull never --wait --wait-timeout 120
```

For custom mounts, the base Compose file forwards these container paths from `.env`. Setting a path alone does not mount a file.

| Variable | Where to mount it | Purpose |
| --- | --- | --- |
| `PROVISIONER_PASSWORD_FILE` | step-ui | Existing CA only. The bundled CA uses its generated connection file. |
| `INITIAL_ADMIN_PASSWORD_FILE` | step-ui | Pair with `INITIAL_ADMIN_USERNAME` to bootstrap an empty installation. |
| `OIDC_CLIENT_SECRET_FILE` | step-ui | Legacy one-time SSO import. Manage subsequent changes in Settings. |

A nonempty direct value wins, even if a file is configured. Empty or unset direct values allow file lookup. Keep new secrets out of `NEXT_PUBLIC_*` variables.

Only trailing CR and LF bytes are removed from files. Spaces are preserved. An unreadable file or one empty after trimming stops backend startup. The backend reads files at startup. Recreate it after rotating a secret. Remove unused bootstrap or import paths when removing their mounts.

`SETTINGS_KEY_FILE` remains a separate path to the settings encryption key. Keep the original key when changing secret mounts.

<a id="start-without-the-wizard"></a>

## Legacy network settings

For LAN access, set `STEP_UI_HOST` to the server's reachable name or IPv4 address and use that address in the browser. With a bundled CA, set `BUNDLED_CA_BIND=127.0.0.1` to keep its own port local while sharing the UI. The UI's protocol choice is separate from the Step CA connection, which uses HTTPS.

LAN HTTP supports local accounts. HTTP sends passwords, sessions and downloads without TLS encryption. Use HTTPS for single sign-on over the network and for one-time terminal downloads.

After an unattended start, run the launcher with the same flags and the `admin` action in a terminal, or [configure an initial administrator](administration.md#accounts-and-single-sign-on) before startup. Missing configuration requires restoration. Do not initialize a replacement inventory.

Network flags alone retain the saved file list. Repeat explicit CA and HTTPS overlays together. A delivered package offers the choice explicitly: the `install` directory refuses --with-ca and never pulls or runs the vendor image, while the `install-ca` directory allows the pinned official image with the same isolation checks.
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
| `up` (default) | Start the selected stack. |
| `new` | Initialize a first installation. |
| `configure` | Verify a stopped 4.x panel before saving changes and restarting. |
| `doctor`, `migrate` | [Verify or migrate isolated copies](migration.md). |
| `--https` | Enable the native HTTPS listener. |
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

**Archived launcher files only.**

### Legacy file selection

For an existing launcher project use `setup.sh` or `setup.bat`. Without explicit files, the original base is `docker-compose.yml`. The first existing override wins in this order on Compose 5.8.1: `compose.override.yml`, `compose.override.yaml`, `docker-compose.override.yml`, `docker-compose.override.yaml`. The wizard records the selection. The verified UI switch retains the project files and mounts.

An explicit file list in the shell or `.env` takes precedence over automatic discovery. With `-f`, repeat every required file in its original order, including any override. For example, check `./setup.sh -- -f docker-compose.yml -f docker-compose.override.yml config` privately before starting. Check the CA address, host mapping and data mounts. Never share the rendered configuration.

Prefer the launchers to protect the inventory selection across restarts. Direct Compose omits that check. After a guided start, Compose reads the saved file selection from `.env`. To start manually, use `docker compose -f docker-compose.yml up -d --no-build --pull never --wait --wait-timeout 120` for an external CA over HTTP without overrides. For other modes, put `-f docker-compose.yml` after `docker compose`, followed by `-f docker-compose.https.yml` for HTTPS and/or `-f docker-compose.ca.yml` for the bundled CA. Use the same files for subsequent actions. For example, to start a local bundled CA and create the first administrator:

```bash
docker compose -f docker-compose.yml -f docker-compose.ca.yml up -d --no-build --pull never --wait --wait-timeout 120
docker compose -f docker-compose.yml -f docker-compose.ca.yml exec step-ui ./main admin create --if-missing
```

## Published ports

One HTTP binding serves the panel and API at http://localhost:3000 and /api. Set STEP_UI_PORT to change it. HTTPS replaces that mapping with port 443 to 8443. Set STEP_UI_HTTPS_PORT or STEP_UI_HTTPS_BIND and check the merged configuration with docker compose config --quiet and docker compose ps. Bundled Step CA has its own port 9000.

For an operator proxy, omit the HTTPS overlay. Forward every path to the same loopback HTTP port, preserve Host, set the original protocol and restrict direct access. Set STEP_UI_ORIGIN to the exact public origin including any nonstandard port. Register that origin plus /api/auth/oidc/callback on both sides of OIDC. The operator owns renewal. The panel cannot edit this certificate.

## Bundled Step CA container

With `--with-ca`, Docker Compose runs the pinned official Smallstep 0.31.0 image from Docker Hub as the `step-ca` service alongside the UI. The installer prints the pinned index and platform manifest it verified before the first start, and refuses to build or sign any CA image itself. On first start, setup creates a root certificate, an intermediate certificate, a JWK provisioner for the UI. ACME is confined to lab tests. It generates
separate random passwords for its keys and the UI provisioner. The root private key and its own password stay in the separate `ca-root-key` volume that only the initializer mounts; see [Root key escrow](operations.md#root-key-escrow). The backend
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
The bundled CA keeps its intermediate issuer key on the Docker host, and its root private key in a separate escrow volume that the running CA and the panel never mount.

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

## Native HTTPS

Choose HTTPS in the wizard or run `./setup.sh --https`. The UI host defaults
to `localhost` for local use. For LAN access, use the DNS name or IPv4
address clients will enter in the browser. Step UI serves the UI and API on
one origin. The only UI port maps to 8443.

| `STEP_UI_TLS_MODE` | How Step UI obtains its certificate |
| --- | --- |
| `off` | HTTP on 8080 without the HTTPS overlay. Use a private network behind your own proxy. |
| `auto` (HTTPS default) | Use the existing pair `tls/cert.pem` and `tls/privkey.pem` if present. On first local use without files or custom paths, obtain a certificate from the selected Step CA. LAN issuance requires an explicit step-ca choice. Loss of configured files blocks startup. An incomplete pair stops startup. |
| `step-ca` | Always obtain the UI certificate from the bundled or external Step CA. The external CA must be reachable from Docker, and its JWK provisioner must be allowed to issue for the requested DNS name or IP. |
| `files` | Use your supplied PEM files. Put the leaf and its intermediates in `tls/cert.pem`, restrict access to `tls/privkey.pem`, and manage renewal yourself. |

With Step CA issuance, the backend checks the CA root fingerprint, the
certificate chain and the UI hostname. It saves the pair in the project's
`proxy-certs` volume. After two thirds of the certificate's lifetime it
requests a replacement. Step UI loads it without a restart. A valid cached
pair survives service restarts and temporary CA outages.

In **Settings → HTTPS certificate**, administrators can choose the CA
maximum when known, the CA default, or a custom duration in days. Managed
HTTPS defaults to the bundled provisioner's configured maximum. An external
CA starts with its default lifetime and enforces its own policy on custom
requests. Saving a change queues a replacement. Step UI keeps serving the
current pair until the issuer returns a verified replacement. The section
appears when the browser connects directly over HTTPS
using a certificate managed by Step UI.

The launcher prints the public root's fingerprint and the command to copy
it on the Docker host:

```bash
docker compose cp step-ui:/managed/leaf/root.crt ./step-ui-root.crt
```

Transfer that public certificate to the client, verify its fingerprint, and
install it as a trusted root for the browser. For an external CA you can
also obtain the public root and fingerprint from its administrator.

Changing the explicit TLS mode in the wizard recreates the affected services.
Set both STEP_UI_TLS_CERT_FILE and STEP_UI_TLS_KEY_FILE relative to tls/ for custom names. The supplied chain ends at an operator-trusted certificate. The server checks every five seconds and keeps the previous valid pair on failure. After files have been selected, removing them stops a restart. Select step-ca explicitly to change issuer. Without the HTTPS overlay use off for HTTP. An old auto example alone does not enable HTTPS.

For direct Compose commands, select `-f docker-compose.yml -f docker-compose.https.yml`
and add `-f docker-compose.ca.yml` for the bundled CA. In Bash you can also
use only `config`, `version`, `logs`, `ps`, `images` and `top` after the launcher separator. For example, run `./setup.sh --https -- logs -f step-ui`.

| HTTPS setting | Default | When to change it |
| --- | --- | --- |
| `STEP_UI_HTTPS_BIND` | `STEP_UI_BIND_ADDRESS:STEP_UI_HTTPS_PORT` | Override the published interface and port, e.g. `127.0.0.1:8443`. |
| `STEP_UI_ORIGIN` | HTTPS hostname and published port | Override it when another reverse proxy changes the browser-facing address. For direct HTTPS access the launcher derives the port from the binding. |

### Private CA hostname

If the backend needs a static address for the CA, keep the hostname from its
TLS certificate in `CA_URL`. Create a local `docker-compose.override.yml`
(ignored by Git) with the following content and set `STEP_CA_HOST` and
`STEP_CA_IP` in `.env`.

```yaml
services:
  step-ui:
    extra_hosts:
      - "${STEP_CA_HOST:?Set the CA hostname}:${STEP_CA_IP:?Set the CA address}"
```

For a legacy HTTP project without a saved file list, the launcher loads this override if no higher-priority override exists. To save it
with a guided HTTPS configuration, use
`./setup.sh --https --override docker-compose.override.yml configure`.

## Certificate algorithms

Smallstep supplies the issuer image separately. The UI build does not rebuild or sign it. See `scripts/issuer.json` in the source checkout.

New bundled installations create an ECDSA P-384 root and intermediate and an ES384 enrollment provisioner. Existing installations retain their CA identity and enrollment keys. Managed HTTPS issues a P-384 service key and rotates an older managed key after startup. The bundled step-ca server generates a P-256 key for its own HTTPS listener. Step UI offers hybrid X25519MLKEM768 key exchange with TLS 1.3 and supports classical clients.

For a new, private deployment whose clients support ML-DSA signatures in TLS, set the following in `.env` before first boot:

```dotenv
BUNDLED_CA_KEY_TYPE=ml-dsa-65
STEP_UI_TLS_KEY_TYPE=ml-dsa-65
```

The first setting selects the root and intermediate only during initial CA creation. The second selects the managed UI certificate and also applies at renewal. Supplied TLS files retain their own algorithms. Clients need TLS signature support as well as X.509 parsing to connect to this panel. Test a new CA in a separate Compose project and distribute its verified public root before moving clients. Keep the existing CA volumes for services that still use the old chain.


### Prepared inventories

For an external CA the default bind directory must be writable by STEP_UI_UID and STEP_UI_GID. For a fresh named volume, mount it at /app/data and let Docker initialize it from the image (1000:1000). For an already prepared volume with another UID, use the long Compose volume syntax with `volume: {nocopy: true}`. Otherwise Docker can reset ownership on an empty volume. Keep existing ownership and match the service UID. The bundled overlay uses its own initializer only for empty storage.
