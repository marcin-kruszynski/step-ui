# Linux offline installation rehearsal

For the local source preview use [standalone Compose](online.md). There is no public installer for this preview. The offline procedure below is a separate lab rehearsal with no production key or public log. Never use a diagnostic candidate for installation.

## Build and test

Use a private empty directory outside this checkout, on a dedicated Linux test machine with Docker Buildx, Compose 5.8.1, Python 3.10+, jq, curl, tar, OpenSSL and GNU utilities. The coordinator requires both Linux architectures through native execution and binfmt. A hosted workflow uses separate native runners. Do not mount real credentials or use a production Docker context.

```bash
set -eu
work=$(mktemp -d)
run=$(openssl rand -hex 12)
bash scripts/distribution/run amd64 "$work" "$run"
amd=$(cat "$work/amd64.digest")
bash scripts/distribution/run arm64 "$work" "$run"
arm=$(cat "$work/arm64.digest")
bash scripts/distribution/run assemble "$work" "$run" "$amd" "$arm"
```

Record the two output hashes separately at job completion. Reuse only the exact verified inputs. Create a fresh directory and ID for a new build. Assembly requires a clean commit, every current and historical CI check, two passing transfers, validated provenance and coverage, one signed UI index and all 24 offline installation trials (12 per platform) and a registry pull and wizard trial per platform. The hosted rehearsal workflow reports native results through job dependencies. It cannot issue local acceptance or publish. PR jobs never pass artifacts to manual jobs. Use `bash scripts/distribution/updates` for a read-only dependency report.

Exit 3 from a platform job means the scan rejected the result. Inspect findings.tsv, scan-proof.json, the full JSON reports and CycloneDX inventories. For local investigation only, run the other platform independently and pass both saved hashes to the same coordinator with diagnostic in place of assemble. A valid diagnostic run returns 3 and retains a signed candidate marked BLOCKED. The transport signature does not permit installation. Missing evidence, a failed command or a failed test stops the affected path. The signing containers use disposable keys without transparency logging. The trust directory holds public keys separately. Verify those independently.

Only the UI is built and signed. The source lab pins the independent test issuer by platform in scripts/issuer.json. Every delivered directory authenticates its own Compose files, scripts and image data through files.json, which the packaged preflight verifies before any Docker call. The signed external installer includes no issuer image, lock, Compose overlay or initializer. Its checks and loader use only the application. The separate install-ca directory delivers the explicit local-CA choice: the pinned official Smallstep 0.31.0 image from Docker Hub, never built or signed here, verified by index, platform manifest, config and layers, also offline. The platform handoff requires successful issuer-proof.json matching the tree, revision, architecture and manifest. Only the isolated source lab creates a temporary bundled fixture. The scan gate covers the UI, the previous UI fixture and dependencies. Issuer verification is separate and does not assess outstanding upstream vulnerabilities. Never load it for an external installation. The previous UI fixture is for upgrade tests only.

## Start a passing test kit

This procedure uses the packaged launchers. Never mix them with the standalone examples or modify the authenticated originals.

Use a new private empty directory, Docker, Compose 5.8.1, Python 3.10+, Bash, OpenSSL, jq and GNU utilities. No Go, Node, source checkout or network pull is required. Obtain the verifier and both pinned test keys independently of the media. Check the entire bundle before loading any image. The example uses amd64. Use arm64 on ARM.

```bash
set -eu
bash /trusted/verify /media/bundle /trusted/cosign.pub /trusted/receipt.pub
arch=amd64
kit=/media/bundle/$arch
products="ui"
for p in $products; do
  ref="s40-$(jq -r .run "$kit/$p.provenance.json")-$p:$arch"
  existing=$(docker image ls -q "$ref")
  test -z "$existing"
done
for p in $products; do docker load -i "$kit/$p.tar"; done
cp -R "$kit/install/." .   # or "$kit/install-ca/." for the pinned official local CA
mkdir -m 700 data tls
bash setup.sh --https new
bash setup.sh --https fingerprint
bash setup.sh --https stop
```

The packaged preflight exports local images to temporary storage and checks config digests before reservation. Before reading an existing inventory volume, even for status, the installer verifies the helper and runs it by immutable image ID. Allow space for the largest image. An unexpected tag, missing service or altered image stops setup. Do not use raw Compose commands to bypass the installer.

The first start requires typing `NEW`. With a prepared configuration and no previous installation, use `--no-build new` to initialize explicitly without the wizard. For a restart use `up`. A valid managed pair with a pinned root allows an offline restart. If only the managed leaf expired during downtime, an online, verified issuer and no pending signature are required to replace it. See [migration](migration.md) before changing versions. Verify the root fingerprint separately before trusting the HTTPS certificate. For HTTP on loopback omit --https consistently. Choose one delivered directory. `install` supports only an external CA, refuses --with-ca and never pulls or runs the vendor image. `install-ca` accepts the pinned official Step CA image and prints its origin and version; pull that image yourself before an offline start. Prepare an empty private data directory owned by the configured application UID and GID (default 1000). Set STEP_UI_UID and STEP_UI_GID to the matching unprivileged user if needed. Copy example.env to .env and set CA_URL, CA_ROOT_FINGERPRINT and PROVISIONER_NAME. Use the provisioner override example with a private password file outside the installation. Pass --override docker-compose.provisioner.example.yml consistently. Keep the project, host and data paths fixed.

## Switch only the UI of an installation

Stop application writes and make a verified backup before the change. Keep the original private installation directory, Compose project, .env, installer, CA and mounts. Verify **both** accepted bundles independently as above. Use the same architecture, compatible version, inventory schema and external issuer. Load only the target ui.tar after checking its tag is free. Do not copy the target installer over the original. Never use the fixture directory or diagnostic files on a real installation.

From the original directory with wizard settings, pass the target map and its SHA-256 from the already verified target SHA256SUMS. For example, with the verified media mounted at /media/new and /media/old on AMD64:

```bash
set -eu
switch_ui() {
  map=amd64/install/images.json
  hash=$(awk -v path="./$map" '$2==path {print $1}' "$1/SHA256SUMS")
  python3 -IB scripts/switch-ui.py "$1/$map" "$hash"
}
switch_ui /media/new
# After checking login and the original issuer fingerprint, return if needed.
switch_ui /media/old
```

This operation recreates just the running UI with no dependency restarts. It does not change the original defaults. Container restarts retain the selected image. A fresh setup up uses the original kit again. To recreate the updated UI, repeat the verified switch. If data recovery is necessary, stop writes and restore the matching backup in isolation. Never delete volumes, pending reservations or ownership markers.
