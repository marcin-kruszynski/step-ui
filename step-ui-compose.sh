#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

COMPOSE_FILES=(
  docker-compose.yml
  docker-compose.https.yml
  docker-compose.network-candidate.yml
  compose.image-tags.yaml
)

ARGS=()

for file in "${COMPOSE_FILES[@]}"; do
  if [[ ! -f "$SCRIPT_DIR/$file" ]]; then
    printf 'ERROR: Missing Compose file: %s\n' "$file" >&2
    exit 1
  fi

  ARGS+=(-f "$file")
done

cd "$SCRIPT_DIR"

exec docker compose "${ARGS[@]}" "$@"
