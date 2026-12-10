#!/usr/bin/env bash
# Build the two Step UI images with matching OCI metadata and keep the build log.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
mkdir -p logs
version=$(cat VERSION)
revision=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
if ! git diff --quiet HEAD -- 2>/dev/null; then revision+="-dirty"; fi
built=$(date -u +%Y-%m-%dT%H:%M:%SZ)
log_file="logs/build-v${version}-${revision}-$(date -u +%Y%m%d-%H%M%S).log"
docker compose -p "${COMPOSE_PROJECT_NAME:-step-ui-build}" --progress=plain build \
    --build-arg "APP_VERSION=$version" --build-arg "GIT_SHA=$revision" \
    --build-arg "BUILD_DATE=$built" "$@" 2>&1 | tee "$log_file"
