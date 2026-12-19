# Changelog

## 3.1.1 — 2026-12-19

Fresh builds of the bundled Step CA could fail with a `digest mismatch` when GitHub regenerated the source archive. BuildKit now fetches the source directly from Git using the same full commit SHA. If you hit this error, retry the build with Step UI 3.1.1.

Thank you to **Kyle Mercer (@KyleMercer)** for finding the problem, contributing the fix in [PR #27](https://github.com/marcin-kruszynski/step-ui/pull/27), and continuing to support Step UI.

This release addresses only [item 1 of issue #26](https://github.com/marcin-kruszynski/step-ui/issues/26). The remaining items are outside its scope.

[Compare v3.1.0 to v3.1.1](https://github.com/marcin-kruszynski/step-ui/compare/v3.1.0...v3.1.1)

## 3.1.0 — 2026-12-18

### Deployment and upgrades

- **Check your launch flags.** On Linux, macOS and Windows, `--lan` now enables LAN access without automatically enabling HTTPS. Use `--lan --https` to keep LAN HTTPS, or `--loopback` for local access. Launching without mode flags reuses the saved configuration. Switching modes removes deselected optional containers but keeps their volumes. LAN HTTP supports local accounts with separate session cookies and sends credentials in clear text. Use HTTPS for network SSO and one-time terminal downloads. [PR #21](https://github.com/marcin-kruszynski/step-ui/pull/21)
- Administrators can check the managed Caddy certificate in **Settings → HTTPS certificate** and choose the CA default, the known maximum or a custom lifetime. The bundled CA defaults to its provisioner maximum. Step UI keeps the current certificate until it verifies a replacement and can fall back to the CA default at initial issuance or renewal.
- Docker secrets can supply the existing CA provisioner password, shared API token, initial admin password and legacy OIDC client secret via `*_FILE`. Nonempty direct values take precedence. Mount the same API token in both services and recreate them together when rotating it. Keep the existing settings encryption key. Unreadable or empty secret files stop backend startup or cause the frontend to return HTTP 500 without issuing a browser ticket. [Deployment guide](https://github.com/marcin-kruszynski/step-ui/blob/v3.1.0/docs/deployment.md#docker-compose-secrets) · [PR #24](https://github.com/marcin-kruszynski/step-ui/pull/24)

### Certificate alerts

- Opt in per destination, including ntfy webhooks, to notifications when Step UI issues a certificate, signs a CSR, renews or revokes a certificate. All four events default to off. Renewals send one event. Delivery runs after changes are committed, without retries or delivery history. Use the final webhook URL because event-enabled destinations reject redirects. [Alerts guide](https://github.com/marcin-kruszynski/step-ui/blob/v3.1.0/docs/administration.md#certificate-events-and-ntfy) · [PR #25](https://github.com/marcin-kruszynski/step-ui/pull/25)
- Expiry checks revalidate pending deliveries after settings changes. MQTT sends sharing a broker and client ID no longer disconnect each other. Hiding names and links uses inventory IDs for older records without serials. Previously retained MQTT messages remain on the broker. Webhook errors omit URLs and response bodies.

[Compare v3.0.0 to v3.1.0](https://github.com/marcin-kruszynski/step-ui/compare/v3.0.0...v3.1.0)

## 3.0.0 — 2026-12-11

Step UI began in October 2025. While the upstream project was quiet, users kept running it, finding bugs and developing features of their own. This first tagged upstream release brings that work back together. You can now start a CA from scratch, give your team access, and take a certificate from first issuance through delivery, expiry alerts, rotation and revocation in one place.

### Thank you, Kyle

A special thank-you to **Kyle Mercer (@KyleMercer)**. Kyle kept Step UI running in his Raspberry Pi homelab, fixed problems he encountered with a real CA, and offered the work back so other operators could use it. His revocation PR landed directly. We also integrated the features and database format of his v2.0.0 fork and later branches, including the Git history. [Kyle’s original offer](https://github.com/marcin-kruszynski/step-ui/issues/4) · [Revocation PR #5](https://github.com/marcin-kruszynski/step-ui/pull/5) · [Fork integration #11](https://github.com/marcin-kruszynski/step-ui/pull/11)

- **Certificate handling.** Kyle made revocation reach Step CA with the correct serial and a revocation token. His fork recovered the new certificate and key that renewal used to discard, exposed serials in Inventory, repaired CSR file upload and warned before navigating away from an unsaved key or signed PEM.
- **Team access.** His fork introduced local accounts with administrator and viewer roles, then added optional OpenID Connect sign-in, support for Authentik and SSO configuration in Settings.
- **Expiry monitoring.** Kyle’s later branches corrected expired-certificate status and added configurable thresholds, delivery history and notifications through SMTP, webhooks, Pushover and MQTT.
- **Builds and deployment.** His fork modernized the frontend, added arm64 support alongside amd64 for the Step CLI, improved container health checks and runtime API configuration, and made the running version and revision visible in the UI.
- **Credential handling.** His work restricted allowed browser origins, added an optional API bearer token and kept the PFX password out of the instructions shipped with the bundle.

### More community contributions

- **@zyrakq** made the browser’s API URL configurable at runtime. One frontend image can serve deployments with different backend addresses. [PR #1](https://github.com/marcin-kruszynski/step-ui/pull/1) · [Upstream follow-up #6](https://github.com/marcin-kruszynski/step-ui/pull/6)
- **@mattmichaels** added RSA and EC key selection, a configurable DNS suffix and full-chain PEM/PFX exports. His work validated CSR signatures and preserved requested names, tightened provisioner credential handling, improved CA trust instructions for iOS and iPadOS, and introduced the optional Caddy HTTPS overlay. [PR #3](https://github.com/marcin-kruszynski/step-ui/pull/3) · [Upstream integration #8](https://github.com/marcin-kruszynski/step-ui/pull/8)
- **@marcin-kruszynski** integrated the community work and brought the upstream deployment, migration, certificate workflows and interface together across PRs #6–#20. [Merged upstream PRs](https://github.com/marcin-kruszynski/step-ui/pulls?q=is%3Apr+is%3Amerged+author%3Amarcin-kruszynski)

### Certificate issuance, delivery and rotation

- Issue certificates with **ML-DSA-44, ML-DSA-65 or ML-DSA-87** leaf keys. The bundled issuer supports all three. New requests default to **ECDSA P-384**, with P-256, RSA-2048 and RSA-3072 also available. A fresh bundled CA can opt into an ML-DSA-65 root and intermediate. A classical issuer still signs an ML-DSA leaf with its classical key. Check algorithm support on the CA, service and clients. [PR #18](https://github.com/marcin-kruszynski/step-ui/pull/18) · [Algorithm and TLS configuration](https://github.com/marcin-kruszynski/step-ui/blob/v3.0.0/docs/deployment.md#certificate-algorithms)
- Save the default key type, validity and public PEM retention in Settings. Override them for an individual request, or submit a CSR when the device holds its own private key. Invalid CSR input now returns HTTP 400 with a reason. [PR #14](https://github.com/marcin-kruszynski/step-ui/pull/14) · [PR #19](https://github.com/marcin-kruszynski/step-ui/pull/19)
- Download a PEM bundle or password-protected PKCS#12. Over HTTPS, send the bundle straight to its destination with a single-use command for Linux, macOS or PowerShell. The encrypted download expires after five minutes. Inventory can retain the public leaf and chain for later downloads. [PR #9](https://github.com/marcin-kruszynski/step-ui/pull/9) · [PR #13](https://github.com/marcin-kruszynski/step-ui/pull/13)
- Renew from a prefilled form and edit the hostname, SANs, key type, lifetime or export format. Download the replacement keypair, install it, then revoke the old serial when ready. Each issuance keeps its own inventory row and the audit event links the replacement to its source. Legacy revocations with unverifiable serials are flagged. [PR #7](https://github.com/marcin-kruszynski/step-ui/pull/7) · [PR #20](https://github.com/marcin-kruszynski/step-ui/pull/20)

### Daily operation

- The refreshed desktop and mobile layouts include persistent light and dark themes. Sort Inventory by expiry or creation date, inspect a serial, and archive or restore expired and revoked records. [PR #20](https://github.com/marcin-kruszynski/step-ui/pull/20)
- Check expiry hourly and notify different destinations at the thresholds you choose. Failed channels can retry without duplicating successful deliveries. Administrators can manage accounts and map OIDC groups to roles. Local users can change their own password, which signs out their other sessions. [Administration guide](https://github.com/marcin-kruszynski/step-ui/blob/v3.0.0/docs/administration.md) · [PR #15](https://github.com/marcin-kruszynski/step-ui/pull/15)
- Open the Root CA page to download the public certificate, verify its fingerprint or scan the direct-download QR code on a phone. [PR #17](https://github.com/marcin-kruszynski/step-ui/pull/17)

### Deployment and upgrades

- Use one base Compose file with optional HTTPS and bundled-CA overlays. The Linux/macOS and Windows setup launchers guide you through local HTTP, local HTTPS or LAN HTTPS. Connect an existing CA or bootstrap a persistent Step CA with JWK and ACME provisioners. Caddy accepts supplied TLS files or obtains a certificate from Step CA. [Compose cleanup #10](https://github.com/marcin-kruszynski/step-ui/pull/10) · [Bundled CA #12](https://github.com/marcin-kruszynski/step-ui/pull/12) · [Quick start](https://github.com/marcin-kruszynski/step-ui/blob/v3.0.0/README.md#quick-start)
- **Upgrading an existing installation?** Back up the data directory and settings key, keep the same Compose project and storage, and deploy the frontend and backend together. Sign-in is required. Create the first local administrator if your installation has no accounts. Ports bind to loopback by default. Choose LAN HTTPS or configure the appropriate bind address for remote access. [Deployment guide](https://github.com/marcin-kruszynski/step-ui/blob/v3.0.0/docs/deployment.md) · [Backup and recovery](https://github.com/marcin-kruszynski/step-ui/blob/v3.0.0/docs/operations.md)
- **Coming from Kyle’s fork?** The first v2 migration takes a SQLite snapshot and preserves users, roles, certificate records, audit events, encrypted settings and alert history. Sign in again after migration. For Kyle’s pre-account v1.0.0, set `STEP_UI_MIGRATE_FROM=kyle` on first start so historical serial numbers are interpreted correctly. [Migration and rollback guide](https://github.com/marcin-kruszynski/step-ui/blob/v3.0.0/docs/migration.md)

[All changes since the original upstream version](https://github.com/marcin-kruszynski/step-ui/compare/90a0e02...v3.0.0)
