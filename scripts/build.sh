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
image=${STEP_UI_IMAGE:-localhost/step-ui:$APP_VERSION}
docker buildx build --load --tag "$image" \
  --build-arg APP_VERSION --build-arg GIT_SHA --build-arg SOURCE_TREE --build-arg BUILD_DATE \
  "$@" "$tmp/src"
