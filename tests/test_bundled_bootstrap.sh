#!/usr/bin/env bash
# Exercise first boot and recovery using only disposable volumes and the pinned CA image.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
work=$(mktemp -d)
project="step-ui-bootstrap-test-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
compose=(docker compose --env-file /dev/null -p "$project" -f docker-compose.yml -f docker-compose.ca.yml)
cleanup() {
    "${compose[@]}" down -v --rmi local --remove-orphans >/dev/null
    rm -rf -- "$work"
}
trap cleanup EXIT

export BUNDLED_CA_HOST=ca.example.test STEP_UI_UID=12345 STEP_UI_GID=12346
run() { "${compose[@]}" run --rm --no-deps -T "$@"; }
fingerprint() {
    run --entrypoint step step-ca certificate fingerprint /home/step/pki/certs/root_ca.crt
}

# Compose build progress can otherwise enter the first captured fingerprint.
"${compose[@]}" build init-ca step-ca
run init-data
run init-ca
first=$(fingerprint)
expected="Curve: P-384"
if [[ ${BUNDLED_CA_KEY_TYPE:-ec-p384} == ml-dsa-65 ]]; then expected="Public Key Algorithm: ML-DSA-65"; fi
for cert in root_ca intermediate_ca; do
    inspection=$(run --entrypoint step step-ca certificate inspect "/home/step/pki/certs/$cert.crt")
    [[ "$inspection" == *"$expected"* ]]
done
run --entrypoint jq step-ca -e '.authority.provisioners | any(.name == "step-ui" and .key.alg == "ES384")' /home/step/pki/config/ca.json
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

# Use a disposable issuance database to exercise ML-DSA without changing the recovery fixture.
run --entrypoint /bin/sh step-ca -ec '
    cd "$(mktemp -d)"
    pki=/home/step/pki
    jq --arg db "$PWD/db" ".db.dataSource = \$db" "$pki/config/ca.json" > ca.json
    step-ca ca.json --password-file "$pki/secrets/ca-password" > server.log 2>&1 &
    pid=$!
    trap "kill $pid 2>/dev/null || true" EXIT
    root="$pki/certs/root_ca.crt"
    for attempt in $(seq 1 30); do
        if step ca health --ca-url https://localhost:9000 --root "$root" >/dev/null 2>&1; then break; fi
        sleep 1
    done
    step certificate inspect https://localhost:9000 --roots "$root" | grep -q "Curve: P-384"
    step ca certificate test.example.test cert.pem key.pem --kty ML-DSA-65 \
        --ca-url https://localhost:9000 --root "$root" --provisioner step-ui \
        --provisioner-password-file "$pki/secrets/provisioner-password"
    step certificate inspect cert.pem | grep -q "Public Key Algorithm: ML-DSA-65"
    step certificate verify cert.pem --roots "$root"
'

# The persistent CA volume still has no issuance database.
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
