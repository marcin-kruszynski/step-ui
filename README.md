# Step-CA Web UI

Step UI is a web interface for Smallstep’s **step-ca**, the certificate authority (CA) that signs TLS certificates for your services. Use the panel to request certificates, deliver them to your servers and get reminders before they expire.

![Step UI dashboard in dark mode with eight example homelab certificates, two expiring soon and one already expired.](docs/screenshots/dashboard-dark.png)

- **Bundled Step CA** — Docker Compose starts a separate `step-ca` container alongside the UI and connects them automatically. Restricted to isolated tests pending upstream fixes.
- **Existing Step CA** — If you already run `step-ca` in another container or on a separate server, point the UI at that instance’s HTTPS address.

**Working version 4.0.0-dev** · Search Inventory by owner or service, compare full serials and open **Inventory → Operations** to investigate an interrupted signature or revocation. Keep unsaved files open. [Recovery and upgrade from 3.x](docs/signing-operations.md) · [Release notes](CHANGELOG.md)

**Upgrading with `API_AUTH_TOKEN` or the old secrets example?** [Restrict backend access before upgrading](docs/migration.md#api-auth-token). The shared token and browser tickets have been removed.

**Upgrading with SSO?** [Enable refresh tokens and current group claims](docs/administration.md#sso-sessions-and-group-changes) when coming from a version before 3.2.0. Those SSO users must sign in once after migration.

## Quick start

[Local distribution rehearsal](docs/distribution.md) · Linux AMD64 and ARM64, no release.

This checkout is for isolated testing. No 4.0 release image is available. Keep existing installations on their current version. Read the [migration checks](docs/migration.md) before changing any configuration.

Use Docker with Compose 5.8.1 (minimum tested), Python 3.10+ (python3 on Unix, py -3 on Windows) and preloaded local images. To prepare them from a clean Git checkout on a build host, run the following commands. Use an external test CA. See [Polish instructions](docs/START-PL.md).

```sh
bash scripts/build.sh

For offline use, transfer the UI image with Docker save/load. Keep the installer, scripts and Compose files together with private data and tls directories. Keep the project name fixed.
For offline use, transfer only the UI image with Docker save/load. Keep the scripts, Compose files and private data together under one project name.
From the project directory, start the wizard for your platform.

| Linux or macOS | Windows (PowerShell) |
| --- | --- |
| `./setup.sh new` | `.\setup.bat new` |

1. Type **NEW** to confirm the first installation. Then press **Enter** to accept the local defaults, choosing an external CA and entering its HTTPS URL, root fingerprint and provisioner credentials. Confirm **Save .env and start these services?** to start the stack.
2. When prompted, create your UI administrator and choose a password of at least 12 characters.
3. Open **http://localhost:3000** on the same computer and sign in. If you changed the port, use the address printed by setup.

### Choose another setup

Use `new` only for a **first start**. Type `NEW` to confirm an empty inventory. Enter cancels. For 3.x, preserve the configuration and run [doctor and migrate on separate copies](docs/migration.md). Each opens the wizard with the corresponding defaults. On Windows, replace `./setup.sh` with `.\setup.bat` and keep the arguments.

| Where will you open the UI? | Start a Step CA container with the UI | Use your existing Step CA |
| --- | --- | --- |
| This computer · HTTP | `./setup.sh --with-ca --loopback new` | `./setup.sh --loopback new` |
| This computer · HTTPS | `./setup.sh --with-ca --loopback --https new` | `./setup.sh --loopback --https new` |
| Another device on the LAN · HTTP | `./setup.sh --with-ca --lan new` | `./setup.sh --lan new` |
| Another device on the LAN · HTTPS | `./setup.sh --with-ca --https --lan new` | `./setup.sh --https --lan new` |

**Using your own Step CA?** Answer **No** to **Run a bundled Step CA?** Enter your instance’s HTTPS URL (reachable from the UI backend container), trusted root fingerprint, and JWK provisioner name and password. [Find your Step CA settings](docs/deployment.md#connect-an-existing-step-ca).

**LAN access.** Enter the name or LAN IP you’ll open in the browser, such as `192.168.1.50`. The CA port can stay local. With HTTPS enabled, Step UI uses your TLS files or gets a certificate from Step CA. For the latter, follow the printed command to copy the public root, verify its fingerprint and install it on the client. [HTTPS and client trust](docs/deployment.md#native-https).

Setup validates your choices before saving `.env`. Keep `.step-ui-inventory` with it after startup. Use a separate project and directory for another CA. Check the stack with `./setup.sh status`, stop it with `./setup.sh down` (data is preserved), and [bring the existing issuer online](docs/operations.md) before restarting with `./setup.sh`. Use `configure` only with a stopped, intact 4.x panel. Restore the complete set if any data is missing.

## Issue your first certificate

1. Open **Issue Certificate**. Enter the service hostname under **Common Name**, for example `nas.home.arpa`. Add any other names clients use under **Subject Alternative Names**.
2. Keep **CA default** for the lifetime and **PEM Bundle** for the format. Select **Issue Certificate**, then **Download Certificate Bundle**.
3. Save the ZIP before leaving the page. For a PEM-based server, install `fullchain.pem` and `privkey.pem`. You can optionally retain the public certificate and chain in **Inventory**. The private key is available in the issuance bundle only.

![Certificate request for photos.home.arpa and two alternate names, using ECDSA P-384 and a 90-day PEM bundle.](docs/screenshots/issue-certificate-dark.png)

**Certificate keys.** ECDSA P-384 is the recommended default. Choose ML-DSA-44, ML-DSA-65 or ML-DSA-87 for post-quantum signatures when your CA, service and clients support them. RSA-3072, RSA-2048 and ECDSA P-256 are also available.

## What you can do

| Task | Where to go |
| --- | --- |
| Get a certificate onto another machine | **Issue Certificate** exports PEM or password-protected PFX. Over HTTPS, copy a one-time download command for Linux, macOS or PowerShell. It expires after five minutes. |
| Keep the private key on an appliance or server | **Sign CSR** accepts a certificate signing request by paste or file upload. Download the signed certificate and chain for the device. |
| Find and rotate certificates | **Dashboard** shows upcoming expirations. In **Inventory**, search by hostname, renew a keypair or revoke a serial. Move expired or revoked records to **Archive** and restore them later. |
| [Get certificate notifications](docs/administration.md#certificate-events-and-ntfy) | **Alerts** checks the local inventory hourly when enabled. Set thresholds for delivery via email, webhook (including ntfy and Discord), Pushover or MQTT. Opt in to issuance, CSR signing, renewal and revocation per destination. |
| Give the team access | In **Settings**, create administrators or read-only viewers, or map identity-provider groups to those roles with OpenID Connect. |
| Set defaults and trust the CA | **Settings** includes DNS suffix and public PEM retention defaults, root installation commands, and version information for both running services. |

In **Inventory**, filter by **Active** and click **Expires** to bring the next certificate due for renewal to the top.

![Active certificate inventory sorted by expiry, with gateway.home.arpa due in two days and grafana.home.arpa in seventeen.](docs/screenshots/inventory-dark.png)

## Guides

- [Certificate downloads and renewal](docs/certificates.md) · PEM, PFX, terminal delivery and key rotation
- [Deployment](docs/deployment.md) · scripted starts, Docker Compose, custom ports and TLS
- [Administration](docs/administration.md) · accounts, single sign-on and notifications
- [Operations and recovery](docs/operations.md) · backups, password recovery, prebuilt images and troubleshooting
- [Migration from KyleMercer’s fork](docs/migration.md#migrate-from-kylemercers-fork) · accounts, history and rollback
- [Local development](docs/development.md) · run from source, build and test

Contributions are welcome via issues and pull requests. Licensed under MIT.
