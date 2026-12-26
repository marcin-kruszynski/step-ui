# Step UI with Step CA

This is an isolated local trial. Version 4.0.0 was withdrawn. The trial image names are local placeholders for the two test builds. There is no public release. Use Docker Engine 29 with the containerd image store and Compose 5.8.1 on Linux AMD64 or ARM64.

1. Save [the standalone Compose file](../compose.trial.yml) as `compose.yml` in a new private directory. Use the trial registry name supplied by the lab. Keep the directory and project name.
2. Run `docker compose up -d`. The one-time initializer prepares the official pinned Step CA, a separate root key store and a verified connection. Wait for healthy services in `docker compose ps`.
3. Run `docker compose exec step-ui ./main admin create` on the host. Enter a username and a unique password of at least 12 characters at the prompts. Open http://localhost:3000 and sign in. The CA listens locally on port 9000.

For file-based setup, mount the private file read-only on step-ui and set `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD_FILE` to the username and container path. Remove those inputs after account creation. Keep local ports on loopback.

## Updates

Change only the number at the end of `x-ui` and run `docker compose up -d` again. The same image supplies the initializer code. Leave the CA pin, project, mounts and ports alone. Keep the hidden `.step-ui` directory and all volumes. Never use `down -v` on an installation.

## Existing installations

Stop writes. In the **original project with the old file still active**, run `docker compose down` once. Confirm both old panel services and any bundled CA have stopped. Keep the same directory, project name, environment, secret mounts, UID/GID, addresses and HTTPS settings. Replace the old service definitions in place with one matching file and run `docker compose up -d`. If COMPOSE_FILE listed a separate CA overlay, remove that old entry. Keep any custom TLS or network overrides adapted to the single step-ui service.

- [Existing bundled CA](../compose.bundled-existing.yml) uses ca-state, ca-client, ca-ui-data and any existing ca-root-key. Keep the original volumes. The running CA uses a verified copy without the root key.
- [Existing external CA and ./data](../compose.existing.yml) keeps the original bind mount. The panel refuses a missing source. Keep HTTPS, OIDC, settings key and provisioner files at their original container paths.

The active inventory is in `state/current/store/data` relative to the project’s state volume. The stopped inventory snapshot is in `current/store/backup` alongside any external key and TLS backup. The escrow volume holds the offline root key and, after import, private recovery copies of the old CA and client. Keep these separate from routine panel backups. Keep the originals offline. Never run two copies of one CA.

On refusal, check `docker compose logs init-ca step-ui` (external CA uses init-state). Restore the complete matching stopped set if anything is missing. For an unbound older database, independently check the old issuer and project before using the existing offline recovery process. Never retry an uncertain signature. Before any new activity, rollback uses the stopped original files, old project and original volumes together. After activity, reconcile the current CA and inventory before recovery.

## I already have a CA

For a **new panel only**, save [external Compose](../compose.external.yml) as `compose.yml`. Set CA_URL to the reachable HTTPS address, CA_ROOT_FINGERPRINT to the trusted fingerprint, and PROVISIONER_NAME to the JWK name. Supply PROVISIONER_PASSWORD from the environment or mount a read-only secret on step-ui and set PROVISIONER_PASSWORD_FILE to its container path. Run the same start and administrator commands. This file references only the UI image.
