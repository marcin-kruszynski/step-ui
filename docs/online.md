# Step UI with Step CA

This is an isolated local trial. Version 4.0.0 was withdrawn. The trial image names are local placeholders for the two test builds. There is no public release. Use Docker Engine 29 with the containerd image store and Compose 5.8.1 on Linux AMD64 or ARM64.

1. Save [the standalone Compose file](../compose.trial.yml) as `compose.yml` in a new private directory. Use the trial registry name supplied by the lab. Keep the directory and project name.
2. Run `docker compose up -d`. The one-time initializer prepares the official pinned Step CA, a separate root key store and a verified connection. Wait for healthy services in `docker compose ps`.
3. Run `docker compose exec step-ui ./main admin create` on the host. Enter a username and a unique password of at least 12 characters at the prompts. Open http://localhost:3000 and sign in. The CA listens locally on port 9000.

For file-based setup, mount the private file read-only on step-ui and set `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD_FILE` to the username and container path. Remove those inputs after account creation. Keep local ports on loopback.

## Updates

Change only the number at the end of `x-ui` and run `docker compose up -d` again. The same image supplies the initializer code. Leave the CA pin, project, mounts and ports alone. Keep the hidden `.step-ui` directory and all volumes. Never use `down -v` on an installation.

## Existing installations

Stop writes. In the **original project with the old file still active**, run `docker compose down` once. Confirm both old panel services and any bundled CA have stopped. Keep the same directory, project name, environment, secret mounts, UID/GID, addresses and HTTPS settings. Choose **one** replacement below. Set `COMPOSE_FILE` to that file alone, removing both old CA and HTTPS overlays. Carry any custom mounts and networks into that file under step-ui. Run `docker compose up -d`. Keep using this file for updates.

- For existing HTTPS use [bundled HTTPS](../compose.bundled-existing.https.yml) or [external HTTPS](../compose.existing.https.yml). Keep proxy-certs, ./tls, the original auto, files or step-ca mode, host, HTTPS binding and OIDC callback including any nonstandard port. Step UI terminates TLS directly. Missing or unreadable keys require restoring the matching files with access for the original UID. Never switch to HTTP to bypass a refusal. A pending signature requires reconciliation with the CA.
- For an existing HTTP installation choose the corresponding file below. Leave the old defaults `STEP_UI_TLS_MODE=auto` and `STEP_UI_HTTPS_PORT=443` unchanged. The initializer checks the previous proxy-certs volume and transport record before allowing HTTP. If all HTTPS evidence was lost, those defaults alone cannot distinguish the two protocols. If unsure, keep the stack stopped and recover the original Compose selection and matching TLS storage. Never delete evidence to force HTTP.

- [Existing bundled CA](../compose.bundled-existing.yml) uses ca-state, ca-client, ca-ui-data and any existing ca-root-key. Keep the original volumes. The running CA uses a verified copy without the root key.
- [Existing external CA and ./data](../compose.existing.yml) keeps the original bind mount. The panel refuses a missing source. Keep HTTPS, OIDC, settings key and provisioner files at their original container paths.

The active inventory is in `current/store/data` relative to the project’s state volume. The stopped inventory snapshot is in `current/store/backup` alongside any external key and TLS backup. The escrow volume holds the offline root key and, after import, private recovery copies of the old CA and client. Keep these separate from routine panel backups. Keep the originals offline. Never run two copies of one CA.

On refusal, check `docker compose logs init-ca step-ui` (external CA uses init-state). Restore the complete matching stopped set if anything is missing. For an unbound older database, independently check the old issuer and project before using the existing offline recovery process. Never retry an uncertain signature. Before any new activity, rollback uses the stopped original files, old project and original volumes together. After activity, reconcile the current CA and inventory before recovery.

## I already have a CA

For a **new panel only**, save [external Compose](../compose.external.yml) as `compose.yml`. Set CA_URL to the reachable HTTPS address, CA_ROOT_FINGERPRINT to the trusted fingerprint, and PROVISIONER_NAME to the JWK name. Supply PROVISIONER_PASSWORD from the environment or mount a read-only secret on step-ui and set PROVISIONER_PASSWORD_FILE to its container path. Run the same start and administrator commands. This file references only the UI image.


[Current backups and recovery](operations.md#storage-and-backups) · [Start with Step CA](../README.md#quick-start)
