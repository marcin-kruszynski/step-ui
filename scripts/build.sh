#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
SOURCE_TREE=$(bash tests/ci/tree)
APP_VERSION=$(cat VERSION)
GIT_SHA=uncommitted
if [[ $SOURCE_TREE == "$(git rev-parse HEAD^{tree})" ]]; then GIT_SHA=$(git rev-parse HEAD); fi
export SOURCE_TREE APP_VERSION GIT_SHA
export BUILD_DATE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
docker compose -f docker-compose.yml -f docker-compose.build.yml build "$@" step-ui
