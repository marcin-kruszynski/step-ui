# Step UI with Docker Compose

## Prepare the local image

Run this preview in isolation with disposable data. Compose pulls the pinned official Smallstep image separately. Use Linux AMD64 or ARM64, Docker Engine 29 with the containerd image store and Compose 5.8.1. Free loopback ports 3000 and 9000. Use a clean shell without inherited Compose, CA or panel settings.

From the root of a clean Git checkout of this version, use Bash and Buildx with network access for build dependencies. Keep the same Docker engine for startup. The build loads `localhost/step-ui:4.0.1-dev` locally. Use an isolated engine with that tag free. No public UI image is available. If you have an internal test kit, obtain the source separately and keep the authenticated files intact.

```bash
bash scripts/build.sh &&
docker image inspect localhost/step-ui:4.0.1-dev --format '{{index .Config.Labels "org.opencontainers.image.version"}} {{index .Config.Labels "org.opencontainers.image.revision"}}'
```

Expect `4.0.1-dev` and the output of `git rev-parse HEAD`. Stop on any mismatch. A tag is a mutable name. Compose can use a cached image and does not check the application version, revision or signed index. Compare the image identity with the trusted build before each start or update. For a previous launcher project keep its original base and [all overlays in order](deployment.md#legacy-file-selection). Never copy a new default over an existing installation.

## New installation with Step CA

1. Copy [the standalone file](../compose.yml) as `compose.yml` to a new private directory outside the checkout. Choose a unique directory name so Compose cannot reuse an old project’s volumes. Change into that directory. Keep it and the project name for subsequent commands.
2. Run `docker compose up -d` and check `docker compose ps -a`. The offline initializer prepares the pinned official Step CA, isolates its root key and sets up verified access for the panel. Expect `init-ca` to exit with code 0, then `step-ca` and `step-ui` to become healthy. On failure check `docker compose logs init-ca step-ca step-ui` privately. If the UI image is missing, verify the local tag and Docker context.
3. In a private interactive terminal run `docker compose exec step-ui ./main admin create`. Enter a username and a unique password of at least 12 characters at the prompts. Sign in at http://localhost:3000 on the host. Port 9000 serves the CA.

For file-based setup, mount the private file read-only on step-ui and set `INITIAL_ADMIN_USERNAME` and `INITIAL_ADMIN_PASSWORD_FILE` to the username and container path. Remove those inputs after account creation. Keep local ports on loopback.

## Remote browser

On another computer, localhost points to that computer. With SSH access, replace `user@docker-host` below with your login and host. Run this on the computer with the browser and leave the session open.

```sh
ssh -N -L 127.0.0.1:3000:127.0.0.1:3000 user@docker-host
```

Open http://localhost:3000 there. Keep both Docker bindings on loopback.

## Device trust

Open **Root CA** and select **Download certificate (.cer)**. Before installation, compare the downloaded public certificate’s **SHA-256 fingerprint** and the displayed value with the output of `docker compose exec step-ui ./main fingerprint` on the trusted Docker host or with the value from your CA administrator. Only if they match, follow the device instructions on **Root CA**. Remove test trust after the rehearsal.

## Updates

[Back up and verify the stopped set](operations.md#storage-and-backups). Make sure the next compatible image is available locally. Change only the number at the end of `x-ui` and run `docker compose up -d` again. The same image supplies the initializer code. Leave the CA pin, project, mounts and ports alone. Keep the hidden `.step-ui` directory and all volumes. Never use `down -v` on an installation.

## Existing installations

For **3.3.0**, rehearse only on isolated copies with a disposable issuer. Prepare the preview image above. Record the original CA fingerprint and an inventory entry. Review [client changes](migration.md#before-switching-to-one-image).

Stop writes. In the **original project with the old file still active**, run `docker compose down` once. Confirm both old panel services and any bundled CA have stopped. Verify a [complete backup](operations.md#storage-and-backups) before replacing anything. Keep the same directory, project name, environment, secret mounts, UID/GID, addresses and HTTPS settings. Copy **one** replacement below into the original project directory under its listed filename. Never start it from the source tree. Set `COMPOSE_FILE` to the copied filename alone in the shell and saved configuration. Check for conflicting shell exports and explicit `-f` arguments. Keep the old files for rollback but leave them out of the new selection. Carry any custom mounts and networks into that file under step-ui. Check `docker compose config` privately for the original project, bindings and mount paths. Run `docker compose up -d`. Sign in with the existing account and compare the issuer fingerprint and inventory entry before allowing writes. Keep using this file for updates.

- For existing HTTPS use [bundled HTTPS](../migration/3.3.0/compose.bundled-existing.https.yml) or [external HTTPS](../migration/3.3.0/compose.existing.https.yml). Keep proxy-certs, ./tls, the original auto, files or step-ca mode, host, HTTPS binding and OIDC callback including any nonstandard port. Step UI terminates TLS directly. Missing or unreadable keys require restoring the matching files with access for the original UID. Never switch to HTTP to bypass a refusal. A pending signature requires reconciliation with the CA.
- For an existing HTTP installation choose the corresponding file below. Leave the old defaults `STEP_UI_TLS_MODE=auto` and `STEP_UI_HTTPS_PORT=443` unchanged. The initializer checks the previous proxy-certs volume and transport record before allowing HTTP. If all HTTPS evidence was lost, those defaults alone cannot distinguish the two protocols. If unsure, keep the stack stopped and recover the original Compose selection and matching TLS storage. Never delete evidence to force HTTP.

- [Existing bundled CA](../migration/3.3.0/compose.bundled-existing.yml) uses ca-state, ca-client, ca-ui-data and any existing ca-root-key. Keep the original volumes. The running CA uses a verified copy without the root key.
- [Existing external CA and ./data](../migration/3.3.0/compose.existing.yml) keeps the original bind mount. The panel refuses a missing source. Keep HTTPS, OIDC, settings key and provisioner files at their original container paths.

The active inventory is in `current/store/data` relative to the project’s state volume. The stopped inventory snapshot is in `current/store/backup` alongside any external key and TLS backup. For bundled installations the escrow volume holds the offline root key and, after import, private recovery copies of the old CA and client. Keep these separate from routine panel backups. Keep the originals offline. Never run two copies of one CA.

On refusal, check `docker compose logs init-ca step-ui` (external CA uses init-state). Restore the complete matching stopped set if anything is missing. For an unbound older database, independently check the old issuer and project before using the existing offline recovery process. Never retry an uncertain signature. Before any new activity, rollback uses the stopped original files, old project and original volumes together. After activity, reconcile the current CA and inventory before recovery.

## I already have a CA

For a **new panel only**, save [external Compose](../samples/compose.external.yml) as `compose.yml` in a new private directory with a unique project name. Set CA_URL to the reachable HTTPS address, CA_ROOT_FINGERPRINT to the trusted fingerprint, and PROVISIONER_NAME to the JWK name. Supply PROVISIONER_PASSWORD from the environment or mount a read-only secret on step-ui and set PROVISIONER_PASSWORD_FILE to its container path. Prepare the local image as above. From the new directory run `docker compose up -d`. Wait for `init-state` to exit successfully and `step-ui` to become healthy, then follow step 3 above. This file references only the UI image.

[Current backups and recovery](operations.md#storage-and-backups)
