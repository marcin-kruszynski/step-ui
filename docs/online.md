# Install Step UI 4.0.0 from the registry

Use these instructions **after** the [stable release](https://github.com/marcin-kruszynski/step-ui/releases/tag/v4.0.0) is public. Stop if the release, checksums or anonymous pull are missing. Linux AMD64 and ARM64 share the [Step UI package](https://github.com/marcin-kruszynski/step-ui/pkgs/container/step-ui). Docker Engine 29 with the containerd store, Compose 5.8.1, Python 3.10+, Bash and GNU tools are required. Reserve temporary space to export and check the local image. No source checkout, Go, Node or build step is needed.

## Verify the installer

Use a private Bash terminal. Copy the full SHA-256 of SHA256SUMS and the index digest from the approved release. A checksum file from the same download alone cannot authenticate the release. There is no production signing key in this process.

```bash
set -euo pipefail
umask 077
arch=$(docker version --format '{{.Server.Arch}}')
case "$arch" in amd64|arm64) ;; *) exit 1 ;; esac
mode=external
base=https://github.com/marcin-kruszynski/step-ui/releases/download/v4.0.0
archive=Step-UI-4.0.0-linux-$arch-$mode.tar
read -rp 'Expected SHA256SUMS hash (64 hex digits) > ' checksum
read -rp 'Expected index digest (sha256:...) > ' index
[[ $checksum =~ ^[0-9a-f]{64}$ && $index =~ ^sha256:[0-9a-f]{64}$ ]]
cd "$(mktemp -d "$HOME/stepui-XXXXXXXX")"
pwd
for f in SHA256SUMS "$archive"; do
  curl -q --proto '=https' --proto-redir '=https' -fsSL "$base/$f" -o "$f"
done
printf '%s  SHA256SUMS\n' "$checksum" | sha256sum --strict -c -
awk -v file="$archive" '$2==file {print}' SHA256SUMS | sha256sum --strict -c -
project=$(basename "$PWD" | tr '[:upper:]' '[:lower:]')
mkdir "$project"
tar --no-same-owner -xf "$archive" -C "$project"
cd "$project"
pwd
export STEP_UI_IMAGE="ghcr.io/marcin-kruszynski/step-ui@$index"
grep -Fx "STEP_UI_IMAGE=$STEP_UI_IMAGE" example.env
```

Record the directory. Use a unique, permanent Compose project name. The package pins the digest in Compose, example.env and the wizard. Never carry unrelated shell overrides into setup. The immutable tags are `v4.0.0` and `4.0.0`. The channels `4.0`, `4` and `latest` may advance after acceptance. Use the full index digest for deployments. A direct download uses `docker pull "$STEP_UI_IMAGE"`. The installer checks the rendered services, selected platform, config and uncompressed layer hashes before use.

## First installation with an external Step CA

In the same shell, choose a unique project, save it with the installation and keep the path fixed. Use an unprivileged user with a writable data directory. Default UID/GID is 1000. Keep matching STEP_UI_UID and STEP_UI_GID for other users. The new directory name is the project name. Use the same non-root Linux account on each restart.

```bash
export STEP_UI_UID="$(id -u)" STEP_UI_GID="$(id -g)"
mkdir -m 700 data tls
bash setup.sh pull
bash setup.sh new
```

Enter NEW, choose loopback and supply the CA HTTPS address reachable from the container, the independently trusted root fingerprint and the JWK provisioner credentials. Create the first administrator and sign in at http://localhost:3000. No Smallstep image is required here. Never use raw Compose up to bypass setup.

## Optional isolated lab issuer

For a **different new project**, select `mode=lab-ca` before downloading. Use the same verification and project steps, then replace the last two commands with `bash setup.sh --with-ca pull` and `bash setup.sh --with-ca new`. Confirm the local issuer in the wizard. Both CA services use the independent official Docker Hub image `smallstep/step-ca:0.31.0` pinned by the index in scripts/issuer.json. It remains restricted to isolated experiments due to unresolved upstream scan findings. Step UI neither distributes nor signs this image. [Protect the root key separately](operations.md#root-key-escrow).

## Restart

Keep the original project name, UID/GID, directory, hidden files, configuration, volumes, CA and overrides. The wizard retains the CA and HTTPS overlays. Stop the stack with `bash setup.sh stop`.

For **lab-ca over HTTP**, this also stops the issuer. In the same directory and Compose project, using the original files, run `docker compose start step-ca`. Wait for `docker compose ps step-ca` to report healthy. Leave the UI stopped. If the container or storage is missing, stop and follow [recovery after down or storage loss](operations.md). Never initialize another CA.

With the original issuer available and the UI stopped, run `bash setup.sh doctor`, then `bash setup.sh up`. Do not repeat new. Restore the entire matching backup on missing data or a pending reservation.

## Migration and offline limits

For 3.x, verify a stopped backup and work on separate copies using [doctor and migrate](migration.md). Do not initialize a fresh installation over old data or start 3.x against a migrated inventory. The online archives contain no image. A previously verified installation can restart from its intact local store with the original CA and TLS constraints. Disconnected first installation from these archives is unsupported. [Offline media rehearsal](distribution.md) uses disposable keys and separate acceptance. It confers no release trust.
