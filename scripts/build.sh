#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
source tests/ci/tree
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
(
  snapshot "$tmp" >"$tmp/tree"
  mkdir "$tmp/src"
  git archive "$(cat "$tmp/tree")" | tar -xf - -C "$tmp/src"
)
read -r SOURCE_TREE <"$tmp/tree"
APP_VERSION=$(cat "$tmp/src/VERSION")
GIT_SHA=uncommitted
if [[ $SOURCE_TREE == "$(git rev-parse HEAD^{tree})" ]]; then GIT_SHA=$(git rev-parse HEAD); fi
export SOURCE_TREE APP_VERSION GIT_SHA
export BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker compose -f "$tmp/src/docker-compose.yml" -f "$tmp/src/docker-compose.build.yml" build "$@" step-ui
