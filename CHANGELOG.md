# Changelog

## 4.0.1

- [Start Step UI](README.md#quick-start) with one Compose file and a separate pinned Step CA. Both initialization and the panel use the same published UI version.
- [Upgrade directly from 3.3.0](docs/migration.md) with the matching CA and transport. Verify the original account, issuer and inventory before reopening access.
- Check the release images against the same OCI index on both native platforms. Release downloads are images only.

## 4.0.0

**Withdrawn.** Historical record only.

- The Linux AMD64 and ARM64 images used an index digest and an external CA by default, with a separate optional Smallstep issuer.
- Before moving from 3.x, stop writers, verify a full backup and rehearse [migration](docs/migration.md) on copies. Keep the old set for rollback. Never open migrated data in 3.x.
- Terminate HTTPS in Go and reload verified certificates. The isolated trial uses the separate official Step CA 0.31.0 image.

- Rehearse offline installation on Linux amd64 and arm64 with a single UI index, signed checksums and test-only keys.
- Serve the exported panel and API from one Go image and one address. Compose uses prepared images. Review old API clients, image overrides and file permissions before installing.
- Drain HTTP requests on termination and update step-ui independently of the bundled CA. See [operations](docs/operations.md).

## 3.3.0 — 2026-12-24

### Certificate inventory and recovery

- **S01** · Compare full serial numbers before reissuing or revoking. If delivery fails, identify the new certificate and keep a working original in place. [#43](https://github.com/marcin-kruszynski/step-ui/pull/43)
- **S02** · Search the full inventory, filter records and maintain owner and service descriptions with conflict detection. [#44](https://github.com/marcin-kruszynski/step-ui/pull/44)
- **S03** · Check signing status after a lost response. Replaying a reserved operation returns its status without signing again. This includes reissue and CSR signing. [#45](https://github.com/marcin-kruszynski/step-ui/pull/45)
- **S04** · Administrators can find their own cases in **Inventory → Operations** after losing the operation number. Review the CA, key and certificate fingerprints and full serials. With sufficient evidence, confirm a reason to add missing metadata or record confirmed revocation locally. One audit event commits with the repair. No CA call, second delivery or repeated notification. [#46](https://github.com/marcin-kruszynski/step-ui/pull/46)

Save open files before leaving. A prepared bundle cannot prove receipt or installation. Recovery cannot recreate keys, public files or terminal downloads. If a key is lost, verify and revoke the **new** serial. Uncertain outcomes, active work and older entries without proof stay blocked. Check with the issuing CA if storage failed. Never resubmit to discover the outcome.

### New installation

Build from the v3.3.0 source using the [setup wizard](https://github.com/marcin-kruszynski/step-ui/blob/v3.3.0/README.md#quick-start). Choose a new bundled CA or supply the trusted root fingerprint and provisioner for an existing CA. No registry images are required.

### Upgrade from 3.2.0

Verify local administrator access, SSO roles and the CA fingerprint. Stop writers and test restoration of the closed database, settings key, configuration, secrets and matching volumes in empty isolation. Keep the same Compose project, CA mode and overrides. Rebuild both services from matching sources. Verify accounts, sessions, Inventory, Archive, history, retained files, settings and Operations after restart. Remove automatic signing and revocation retries from scripts and proxies. Legacy signing without a stable idempotency key cannot deduplicate separate requests.

**Existing external CA.** Compare the stored root fingerprint with an independent trusted copy before upgrading. An older record without a matching stored CA binding or verified issuance remains readable, but reissue and revocation from that record are blocked. Restore a correctly bound backup or have the original CA administrator verify and manage the certificate independently. Never assign old records by changing the configured fingerprint. A conflicting key, issuer or request leaves the result unconfirmed and prevents delivery. A CSR Inventory failure alone does not call for revocation.

From 3.0.0, 3.1.0 or 3.1.1, first restrict backend access, retire the shared API token and browser ticket configuration and enable SSO refresh tokens and current group claims. Existing SSO sessions end once on migration. [Upgrade checklist and API limits](https://github.com/marcin-kruszynski/step-ui/blob/v3.3.0/docs/signing-operations.md)

### Rollback

To suspend repairs alone, set `STEP_UI_DISABLE_REPAIR=1` and recreate the backend. For a full rollback, stop writes and preserve the latest journal and data. Account for all later CA and local changes, including outstanding requests and revocations. Stop if anything is unresolved. Restore the matching prior software, configuration, keys and data together. Verify the CA binding and access before resuming writes. Database rollback cannot undo CA actions.

[Compare v3.2.0 to v3.3.0](https://github.com/marcin-kruszynski/step-ui/compare/v3.2.0...v3.3.0)

## 3.2.0 — 2026-12-22

### Security update for SSO

**Upgrade if you use OpenID Connect.** In Step UI 3.0.0, 3.1.0 and 3.1.1, removing a user from the authorized groups could leave an existing session usable until expiry. A former administrator could still issue or revoke certificates. Local accounts were unaffected. Until you can update, restrict access to both the UI and API to currently authorized users at your network boundary.

Step UI now checks active SSO sessions silently every five minutes by default (configurable from 30 to 300 seconds). After inactivity, the first protected request past the deadline must pass a check. Allow for any delay in the provider's group data. A confirmed loss of all allowed groups ends all sessions for that identity. On demotion, only the rechecked session continues as Viewer. A rejected refresh grant ends that session. An outage blocks overdue requests with HTTP 503 until verification succeeds. Unchanged permissions preserve the original expiry.

Administrators can use **Settings → User Accounts → End sessions**, review session events in **Audit Log**, and opt into SSO outage and recovery notifications under **Alerts → Service availability**. [SSO configuration and behavior](https://github.com/marcin-kruszynski/step-ui/blob/v3.2.0/docs/administration.md#sso-sessions-and-group-changes)

### Before upgrading from 3.1.1

1. Confirm local administrator access. Stop the stack and [back up the matching volumes, database, settings key and configuration](https://github.com/marcin-kruszynski/step-ui/blob/v3.2.0/docs/operations.md#storage-and-backups). Keep the same Compose project name.
2. **If you used the shared API token**, restrict direct access to the backend before removing the old token settings and secret mounts. The browser ticket and shared token check have been retired. Nonempty legacy settings can prevent startup. Replace the old secrets example with `docker-compose.provisioner.example.yml`. [Migration steps](https://github.com/marcin-kruszynski/step-ui/blob/v3.2.0/docs/migration.md#api-auth-token) · [#30](https://github.com/marcin-kruszynski/step-ui/pull/30)
3. **If you use SSO**, enable refresh tokens and provide current groups in UserInfo when available. With authentik, request `offline_access` and enable the provider's matching scope mapping. Without a refresh token, new SSO sign-ins cannot complete. Existing SSO sessions end once at upgrade. Local sessions retain their original expiry.
4. Rebuild and recreate the backend and frontend together. Verify local and SSO access, roles, Inventory and alert settings. To roll back, restore the matching pre-upgrade data, configuration and images together.

### Certificates, access and reliability

- Step UI now checks that the bundled CA matches the inventory before it commits a database migration. A mismatch rolls back schema and session changes. Restore the matching volumes before retrying.
- Administrators can filter **Audit Log** by actor, certificate, action and result, including failed issuance, CSR signing, renewal and revocation. If key packaging fails after issuance, Inventory retains the certificate and serial for revocation. Revoke that serial before retrying. [#31](https://github.com/marcin-kruszynski/step-ui/pull/31) · [#32](https://github.com/marcin-kruszynski/step-ui/pull/32)
- Viewers see alert status only. Destination details, recipients and diagnostics are restricted to administrators. Step UI now rejects MQTT broker URLs containing a username or password before the host and redacts that part of previously saved URLs in configuration responses and connection errors. Keep secrets out of all URL fields, including paths and query strings. Move any existing credentials to the dedicated fields and rotate passwords that may have been exposed. [#29](https://github.com/marcin-kruszynski/step-ui/pull/29) · [#39](https://github.com/marcin-kruszynski/step-ui/pull/39)
- Certificate common names are trimmed and validated before reaching the CA. Empty names, leading hyphens, control characters and names over 64 characters are rejected. [#40](https://github.com/marcin-kruszynski/step-ui/pull/40)
- The API caps request bodies at 1 MiB and sets HTTP timeouts. Oversized requests with a declared length return HTTP 413 with the appropriate headers for the trusted origin. Step CLI operations have deadlines and support cancellation. [#33](https://github.com/marcin-kruszynski/step-ui/pull/33) · [#41](https://github.com/marcin-kruszynski/step-ui/pull/41)
- Updated frontend dependencies and lockfile entries for brace-expansion, cross-spawn, glob, sucrase, postcss-selector-parser, picomatch and semver. [#34](https://github.com/marcin-kruszynski/step-ui/pull/34) · [#35](https://github.com/marcin-kruszynski/step-ui/pull/35) · [#36](https://github.com/marcin-kruszynski/step-ui/pull/36) · [#37](https://github.com/marcin-kruszynski/step-ui/pull/37) · [#38](https://github.com/marcin-kruszynski/step-ui/pull/38)

### Thank you, Kyle

Thank you to **Kyle Mercer (@KyleMercer)** for [the detailed review of Step UI](https://github.com/marcin-kruszynski/step-ui/issues/26), the MQTT, common name and HTTP changes, the private SSO report and the independent verification with authentik.

[Compare v3.1.1 to v3.2.0](https://github.com/marcin-kruszynski/step-ui/compare/v3.1.1...v3.2.0)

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
