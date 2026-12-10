#!/usr/bin/env bash
# Exercise first boot and recovery using only disposable volumes and the pinned CA image.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
project="step-ui-bootstrap-test-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
compose=(docker compose --env-file /dev/null -p "$project" -f docker-compose.yml -f docker-compose.ca.yml)
cleanup() {
    "${compose[@]}" down -v --remove-orphans >/dev/null
    rm -rf -- "$work"
}
trap cleanup EXIT

export BUNDLED_CA_HOST=ca.example.test STEP_UI_UID=12345 STEP_UI_GID=12346
run() { "${compose[@]}" run --rm --no-deps -T "$@"; }
fingerprint() {
    run --entrypoint step step-ca certificate fingerprint /home/step/pki/certs/root_ca.crt
}

run init-data
run init-ca
first=$(fingerprint)
run --entrypoint jq step-ca -e '.authority.provisioners | any(.name == "step-ui" and .claims.maxTLSCertDuration == "8760h")' /home/step/pki/config/ca.json
BUNDLED_CA_MAX_CERT_DAYS=90 run init-ca
run init-ca
[[ "$first" == "$(fingerprint)" ]]
run --entrypoint /bin/sh init-ca -ec '
    test "$(stat -c "%u:%g:%a" /client/connection.json)" = "12345:12346:400"
    test "$(jq -r .fingerprint /client/connection.json)" = "$1"
    test "$(jq -r .max_duration /client/connection.json)" = "2160h"
    test "$(jq -r .password /client/connection.json)" = "$(cat /state/pki/secrets/provisioner-password)"
    ! cmp -s /state/pki/secrets/ca-password /state/pki/secrets/provisioner-password
' sh "$first"

run --entrypoint jq step-ca -e '[.authority.provisioners[] | select(.type == "ACME") | .claims.maxTLSCertDuration] == [null]' /home/step/pki/config/ca.json
BUNDLED_CA_HOST=new.example.test run init-ca
run --entrypoint jq step-ca -e '.dnsNames | (index("new.example.test") != null and index("ca.example.test") != null)' /home/step/pki/config/ca.json
[[ "$first" == "$(fingerprint)" ]]

# The issuer process has not run in this test, so it has no issuance database.
# A restored UI inventory must not be served by an empty CA database.
run --entrypoint /bin/sh init-data -ec 'touch /app/data/certs.db'
if run init-ca > "$work/database.log" 2>&1; then
    echo "Unexpected acceptance of a missing issuance database" >&2; exit 1
fi
grep -q 'CA issuance database is missing' "$work/database.log"

# Simulate losing only the authority volume; the surviving installation must
# never be silently connected to a newly generated CA.
docker volume rm "${project}_ca-state" >/dev/null
if run init-ca > "$work/loss.log" 2>&1; then
    echo "Unexpected regeneration of a missing CA" >&2; exit 1
fi
grep -q 'CA state is missing for this installation' "$work/loss.log"
echo "Bundled CA bootstrap and recovery checks passed."
