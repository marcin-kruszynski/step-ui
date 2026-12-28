#!/usr/bin/env bash
# Exercise first boot and recovery using only disposable volumes and the pinned CA image.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
STEP_UI_IMAGE="${STEP_UI_IMAGE:-localhost/step-ui:$(cat VERSION)}"
export STEP_UI_IMAGE
work=$(mktemp -d)
project="step-ui-bootstrap-test-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
legacy=scripts/distribution/legacy
files=(--env-file /dev/null --project-directory "$PWD" -f "$legacy/docker-compose.yml" -f "$legacy/docker-compose.ca.yml")
compose=(docker compose -p "$project" "${files[@]}")
cleanup() {
    "${compose[@]}" down -v >/dev/null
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

run --entrypoint jq step-ca -e '[.authority.provisioners[] | select(.type == "ACME") | .claims.maxTLSCertDuration] == []' /home/step/pki/config/ca.json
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
    step certificate inspect https://localhost:9000 --roots "$root" | grep -q "Curve: P-256"
    step ca certificate test.example.test cert.pem key.pem --kty ML-DSA-65 \
        --ca-url https://localhost:9000 --root "$root" --provisioner step-ui \
        --provisioner-password-file "$pki/secrets/provisioner-password"
    step certificate inspect cert.pem | grep -q "Public Key Algorithm: ML-DSA-65"
    step certificate verify cert.pem --roots "$root"
'

# The root private key and its own password stay in the escrow volume, which
# neither the running CA nor the panel mounts.
run --entrypoint /bin/sh init-ca -ec '
    test ! -e /state/pki/secrets/root_ca_key
    test "$(stat -c "%u:%g:%a" /escrow/root_ca_key)" = "0:0:400"
    test "$(stat -c "%u:%g:%a" /escrow/root_ca_key-password)" = "0:0:400"
    step crypto key public /escrow/root_ca_key --password-file /escrow/root_ca_key-password > /tmp/escrow.pub
    step crypto key public /state/pki/certs/root_ca.crt > /tmp/state.pub
    cmp -s /tmp/escrow.pub /tmp/state.pub
    ! cmp -s /escrow/root_ca_key-password /state/pki/secrets/ca-password
    ! cmp -s /escrow/root_ca_key-password /state/pki/secrets/provisioner-password
'
"${compose[@]}" config --format json | jq -e '
    [.services | to_entries[] | select(.key != "init-ca") | (.value.volumes // []) | .[].source]
    | index("ca-root-key") == null' >/dev/null

# An older state that still exposes the root key stops the start and keeps
# every byte. Nothing is deleted, moved or replaced automatically.
before=$(run --entrypoint /bin/sh step-ca -ec 'cd /home/step/pki && sha256sum config/ca.json certs/*.crt secrets/*')
run --entrypoint /bin/sh step-ca -ec 'cp /home/step/pki/secrets/ca-password /home/step/pki/secrets/root_ca_key'
if run init-ca > "$work/rootkey.log" 2>&1; then
    echo "Unexpected acceptance of a state holding the root key" >&2; exit 1
fi
grep -q 'still holds the root private key' "$work/rootkey.log"
run --entrypoint /bin/sh step-ca -ec 'rm /home/step/pki/secrets/root_ca_key'
after=$(run --entrypoint /bin/sh step-ca -ec 'cd /home/step/pki && sha256sum config/ca.json certs/*.crt secrets/*')
[[ "$before" == "$after" ]]
run init-ca
[[ "$first" == "$(fingerprint)" ]]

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

# A separate disposable project proves the escrow refusals without touching the
# recovery fixture above. The interruption control owns every labelled
# resource, so it never runs this block.
if [[ -z "${interrupt_phase:-}" ]]; then
second="step-ui-escrow-test-$(basename "$work" | tr '[:upper:]' '[:lower:]' | tr -cd 'a-z0-9')"
compose2=(docker compose -p "$second" "${files[@]}")
drop_volume() {
    docker volume rm "$1" >/dev/null 2>&1 || true
}
cleanup2() {
    for name in ca-state ca-client ca-ui-data ca-root-key; do
        drop_volume "${second}_$name"
    done
}
trap 'cleanup2; cleanup' EXIT

# An interrupted initialization leaves an escrow key without any CA. It must
# stop instead of replacing or adopting that key.
"${compose2[@]}" run --rm --no-deps -T --entrypoint /bin/bash init-ca -ec '
    step crypto rand 64 --format hex > /escrow/root_ca_key-password
    step certificate create interrupted /tmp/root.crt /escrow/root_ca_key \
        --profile root-ca --kty EC --curve P-384 --password-file /escrow/root_ca_key-password >/dev/null
    chmod 0400 /escrow/root_ca_key /escrow/root_ca_key-password
' >/dev/null
if "${compose2[@]}" run --rm --no-deps -T init-ca > "$work/interrupted.log" 2>&1; then
    echo "Unexpected replacement of an escrow key" >&2; exit 1
fi
grep -q 'escrow already holds material' "$work/interrupted.log"

# An escrow key without its password is an incomplete state.
for name in ca-state ca-client ca-root-key; do
    drop_volume "${second}_$name"
done
"${compose2[@]}" run --rm --no-deps -T init-ca >/dev/null
"${compose2[@]}" run --rm --no-deps -T --entrypoint /bin/bash init-ca -ec 'rm /escrow/root_ca_key-password' >/dev/null
if "${compose2[@]}" run --rm --no-deps -T init-ca > "$work/incomplete.log" 2>&1; then
    echo "Unexpected acceptance of an incomplete escrow" >&2; exit 1
fi
grep -q 'Incomplete root key escrow' "$work/incomplete.log"

# A foreign escrow must never be attached to this CA.
for name in ca-state ca-client ca-root-key; do
    drop_volume "${second}_$name"
done
"${compose2[@]}" run --rm --no-deps -T init-ca >/dev/null
"${compose2[@]}" run --rm --no-deps -T --entrypoint /bin/bash init-ca -ec '
    step crypto rand 64 --format hex > /tmp/other-password
    step certificate create foreign /tmp/other.crt /escrow/root_ca_key \
        --profile root-ca --kty EC --curve P-384 --password-file /tmp/other-password --force >/dev/null
    cp /tmp/other-password /escrow/root_ca_key-password
    chmod 0400 /escrow/root_ca_key /escrow/root_ca_key-password
' >/dev/null
if "${compose2[@]}" run --rm --no-deps -T init-ca > "$work/foreign.log" 2>&1; then
    echo "Unexpected acceptance of a foreign escrow" >&2; exit 1
fi
grep -q 'belongs to a different CA' "$work/foreign.log"
cleanup2
trap cleanup EXIT
fi
echo "Bundled CA bootstrap and recovery checks passed."
