#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
docker compose version >/dev/null
if [[ ! -f .env ]]; then
    (umask 077; cp example.env .env)
    echo "Fill in your CA settings in .env, then run ./setup.sh again."
    exit 0
fi

docker compose up -d --build
echo "For a new installation, run: docker compose exec backend ./main admin create"
echo "Open http://localhost:3000 and sign in."
