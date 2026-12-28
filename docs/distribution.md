# Private distribution rehearsal

These test kits exercise legacy launchers and recovery in isolation. Keep them private. Public releases distribute only images. See [Compose options](online.md).

## Build and test

Use a private empty directory outside this checkout, on a dedicated Linux test machine with Docker Buildx, Compose 5.8.1, Python 3.10+, jq, curl, tar, OpenSSL and GNU utilities. The coordinator requires both Linux architectures through native execution and binfmt. Local assembly also needs Node.js and sandboxed Chromium at `/usr/bin/chromium`. It reuses the pinned Playwright client from the browser checks. Both platforms pull the same index from a temporary loopback registry and verify login, the rendered footer and API. Each 3.3.0 import starts directly on 4.0.1 with a fresh copy for each CA and transport. A separate update checks account, CA identity and saved settings. It starts with the separately compiled 4.0.1-0 fixture and changes only the number to 4.0.1. A hosted workflow uses separate native runners. Do not mount real credentials or use a production Docker context.

Start at the root of a clean Git checkout with full history. A source archive alone cannot supply the five 3.x commits pinned in `tests/ci/run`. Verify those exact objects before either platform job. Prepare the native Go image in the lab engine using the exact reference below from `tests/ci/s45-prepare`. The seed helper runs with `--pull never`. If inspection fails, stop and preload that exact image from a trusted cache or, where network access is authorized, run `docker pull "$go_image"` and repeat the inspection. Dependency retrieval during preparation and builds also needs access to its sources or prepared caches.

```bash
set -euo pipefail
umask 077
history_ids=$(grep -Eo 'release 3\.[0-9]+\.[0-9]+ [0-9a-f]{40}' tests/ci/run | cut -d' ' -f3 | sort -u)
test "$(wc -l <<< "$history_ids")" -eq 5
for sha in $history_ids; do
  test "$(git rev-parse --verify "$sha^{commit}")" = "$sha"
done
go_image=$(grep -Eo 'golang:[^ ]+@sha256:[0-9a-f]{64}' tests/ci/s45-prepare)
docker image inspect "$go_image" --format '{{.Os}}/{{.Architecture}} {{.Id}}'
```

Confirm the image matches the engine platform. In the same Bash shell run preparation and both builds once.

```bash
work=$(mktemp -d)
run=$(openssl rand -hex 12)
bash tests/ci/s45-prepare "$work"
bash scripts/distribution/run amd64 "$work" "$run"
amd=$(cat "$work/amd64.digest")
bash scripts/distribution/run arm64 "$work" "$run"
arm=$(cat "$work/arm64.digest")
```

**Choose exactly one assembly command.** Assembly already runs `tests/ci/run all` and the installation checks on both platforms. The default verifies each historical Git tag against its pinned commit.

```bash
bash scripts/distribution/run assemble "$work" "$run" "$amd" "$arm"
```

For a tagless local checkout only, after independently verifying all five historical commits above, use this command instead. It resolves the pinned commit IDs directly. Do not create tags or bypass a conflicting tag.

```bash
bash scripts/distribution/run assemble "$work" "$run" "$amd" "$arm" local-sha
```
