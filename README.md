# Step-CA Web UI

Step UI is a web interface for Smallstep’s **step-ca**, the certificate authority (CA) that signs TLS certificates for your services. Use the panel to request certificates, deliver them to your servers and get reminders before they expire.

![Step UI dashboard in dark mode with eight example homelab certificates, two expiring soon and one already expired.](docs/screenshots/dashboard-dark.png)

<a id="quick-start"></a>

## Quick start with Step CA

**Local trial only. Version 4.0.0 was withdrawn.** Use the isolated trial registry on Linux AMD64 or ARM64 with Docker Engine 29, containerd and Compose 5.8.1. [English guide](docs/online.md) · [Instrukcja po polsku](docs/START-PL.md)

Save [compose.yml](compose.trial.yml) in an empty private directory with the local trial image reference. Run `docker compose up -d`. Step UI connects automatically to a separate official Step CA. Both ports are local. Only the offline initializer mounts the root key.

When both services are healthy, run `docker compose exec step-ui ./main admin create` and follow the private prompts. Sign in at http://localhost:3000.

**Next update** — Change only the version on the `x-ui` line and run `docker compose up -d`. Keep the same project, volumes and hidden `.step-ui` directory.

**Existing panel** — Stop writes and run `docker compose down` once with the old file in its original project. Keep the configuration and secret mounts. Replace the service definitions with [existing bundled CA](compose.bundled-existing.yml) or [existing external CA and ./data](compose.existing.yml). For HTTPS choose [bundled HTTPS](compose.bundled-existing.https.yml) or [external HTTPS](compose.existing.https.yml) instead. Set COMPOSE_FILE to the single replacement file, removing both legacy overlays. Run `docker compose up -d`. Keep the original volumes and the automated backup. [Storage and recovery](docs/online.md#existing-installations)

**Already running a CA elsewhere?** [Start only a new panel](docs/online.md#i-already-have-a-ca) with its trusted fingerprint and provisioner.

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
- [Deployment](docs/online.md) · bundled Step CA, automatic transition, HTTPS and external CA
- [Administration](docs/administration.md) · accounts, single sign-on and notifications
- [Operations and recovery](docs/operations.md) · current storage, backups, password recovery and rollback
- [Migration from KyleMercer’s fork](docs/migration.md#migrate-from-kylemercers-fork) · accounts, history and rollback
- [Local development](docs/development.md) · run from source, build and test

Contributions are welcome via issues and pull requests. Licensed under MIT.
