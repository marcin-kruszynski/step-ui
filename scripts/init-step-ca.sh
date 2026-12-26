#!/usr/bin/env bash
set -euo pipefail
umask 077

state=/state/pki
connection=/client/connection.json
escrow=/escrow
root_key="$escrow/root_ca_key"
root_password="$escrow/root_ca_key-password"
fail() {
    printf 'Step CA: %s\n' "$*" >&2
    exit 1
}
[[ "$BUNDLED_CA_HOST" =~ ^[[:alnum:]][[:alnum:].-]*$ ]] ||
    fail "Use a DNS hostname or IPv4 address for BUNDLED_CA_HOST. Set its port separately with BUNDLED_CA_PORT."
[[ -d "$escrow" ]] ||
    fail "The root key escrow volume is not mounted at /escrow. Add ca-root-key to init-ca only."

# Publish a complete PKI in one rename. step writes absolute paths into ca.json,
# so initialize in tmpfs at the path the running CA will use.
exec 9>/state/.init.lock
flock -x 9
days=${BUNDLED_CA_MAX_CERT_DAYS:-}
if [[ ! -d "$state" ]]; then
    days=${days:-365}
fi
if [[ -n "$days" ]]; then
    [[ "$days" =~ ^[1-9][0-9]{0,5}$ && "$days" -le 106751 ]] || fail "BUNDLED_CA_MAX_CERT_DAYS must be between 1 and 106751."
fi
if [[ ! -d "$state" ]]; then
    if [[ -e "$connection" || -e /inventory/certs.db ]]; then
        fail "CA state is missing for this installation. Restore the matching ca-state volume."
    fi
    shopt -s dotglob nullglob
    for existing in /state/*; do
        case "$existing" in
            /state/.init.lock|/state/.bootstrap.*) ;;
            *) fail "Unrecognized CA volume layout. Restore the matching ca-state volume." ;;
        esac
    done
    # Never replace an escrow key. An interrupted initialization leaves one
    # behind; the administrator decides whether to keep or remove it.
    if [[ -e "$root_key" || -e "$root_password" ]]; then
        fail "The root key escrow already holds material. Restore the matching ca-root-key volume, or remove it deliberately before initializing a new CA."
    fi
    export STEPPATH=/home/step/pki
    mkdir -p "$STEPPATH/secrets"
    step crypto rand 64 --format hex > "$STEPPATH/secrets/ca-password"
    step crypto rand 64 --format hex > "$STEPPATH/secrets/provisioner-password"
    # The root key gets its own password and never enters the CA state.
    step crypto rand 64 --format hex > "$root_password"
    chmod 0400 "$root_password"
    dns=(--dns "$BUNDLED_CA_HOST")
    for host in step-ca localhost 127.0.0.1; do
        [[ "$host" == "$BUNDLED_CA_HOST" ]] || dns+=(--dns "$host")
    done
    case "${BUNDLED_CA_KEY_TYPE:-ec-p384}" in
        ec-p384) ca_key=(--kty EC --curve P-384) ;;
        ml-dsa-65) ca_key=(--kty ML-DSA-65) ;;
        *) fail "BUNDLED_CA_KEY_TYPE must be ec-p384 or ml-dsa-65." ;;
    esac
    password="$STEPPATH/secrets/ca-password"
    step certificate create "Step UI CA Root CA" /tmp/root.crt "$root_key" \
        --profile root-ca "${ca_key[@]}" --password-file "$root_password"
    chmod 0400 "$root_key"
    step ca init --root /tmp/root.crt --key "$root_key" --key-password-file "$root_password" --deployment-type standalone --name "Step UI CA" \
        "${dns[@]}" \
        --address :9000 --with-ca-url https://step-ca:9000 \
        --provisioner step-ui --provisioner-password-file "$STEPPATH/secrets/provisioner-password" \
        --password-file "$STEPPATH/secrets/ca-password"
    # ca init creates a P-256 intermediate. Replace it before publishing this new PKI.
    step certificate create "Step UI CA Intermediate CA" "$STEPPATH/certs/intermediate_ca.crt" \
        "$STEPPATH/secrets/intermediate_ca_key" --profile intermediate-ca "${ca_key[@]}" \
        --ca /tmp/root.crt --ca-key "$root_key" --ca-password-file "$root_password" --password-file "$password" --force

    # JOSE enrollment tokens use ES384 even for an ML-DSA certificate hierarchy.
    step crypto jwk create /tmp/provisioner.pub /tmp/provisioner.jwe --kty EC --crv P-384 --alg ES384 \
        --use sig --password-file "$STEPPATH/secrets/provisioner-password"
    step crypto jose format < /tmp/provisioner.jwe > /tmp/provisioner.compact
    jq --slurpfile pub /tmp/provisioner.pub --rawfile enc /tmp/provisioner.compact '
        (.authority.provisioners[] | select(.type == "JWK" and .name == "step-ui")) |=
            (.key = $pub[0] | .encryptedKey = ($enc | rtrimstr("\n")))' \
        "$STEPPATH/config/ca.json" > /tmp/ca.json
    cp /tmp/ca.json "$STEPPATH/config/ca.json"
    stage=$(mktemp -d /state/.bootstrap.XXXXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    cp -a "$STEPPATH/." "$stage/"
    [[ ! -e "$stage/secrets/root_ca_key" ]] ||
        fail "The root private key must never reach the CA state. Nothing was published."
    # A fresh CA and inventory share a non-secret identifier. Never
    # reconstruct it from a replacement volume on subsequent starts.
    if [[ -f /inventory/.step-ui-bootstrap && ! -L /inventory/.step-ui-bootstrap ]]; then
        id=$(cat /inventory/.step-ui-bootstrap)
        [[ "$id" =~ ^[0-9a-f-]{36}$ ]] || fail "Invalid inventory bootstrap identifier."
        printf '%s\n' "$id" > "$stage/.step-ui-bootstrap"
    fi
    chown -R 1000:1000 "$stage"
    mv -T "$stage" "$state"
fi

for file in config/ca.json certs/root_ca.crt certs/intermediate_ca.crt \
            secrets/intermediate_ca_key secrets/ca-password secrets/provisioner-password; do
    [[ -s "$state/$file" ]] || fail "Incomplete CA state ($file is missing). Restore the ca-state volume."
done
# An older state still exposes the root key to the running CA and to every
# ordinary backup. Refuse without touching it; the administrator moves it.
if [[ -e "$state/secrets/root_ca_key" ]]; then
    fail "This CA state still holds the root private key. Stop the CA, move secrets/root_ca_key into the ca-root-key volume with its own password as described in docs/operations.md#root-key-escrow, then start again. Nothing was changed."
fi
if [[ -e "$root_key" || -e "$root_password" ]]; then
    [[ -s "$root_key" && -s "$root_password" ]] ||
        fail "Incomplete root key escrow. Restore the matching ca-root-key volume."
    step crypto key public "$root_key" --password-file "$root_password" > /tmp/escrow.pub ||
        fail "The root key escrow cannot be opened. Restore the matching ca-root-key volume."
    step crypto key public "$state/certs/root_ca.crt" > /tmp/state.pub ||
        fail "Cannot read the public root certificate. Restore the ca-state volume."
    cmp -s /tmp/escrow.pub /tmp/state.pub ||
        fail "The root key escrow belongs to a different CA. Restore the matching ca-root-key volume."
    rm -f /tmp/escrow.pub /tmp/state.pub
else
    printf 'Step CA: the root key escrow is empty. This CA keeps issuing, but it cannot sign a new intermediate. Restore ca-root-key from its separate backup.\n' >&2
fi
if [[ -d "$state/db" && -n "$(ls -A "$state/db")" && ! -s /inventory/certs.db ]]; then
    # step-ca creates its own database before step-ui can open SQLite.
    # Retry only on the matching, never-opened inventory.
    [[ ! -e /inventory/certs.db && ! -e /inventory/.step-ui-owner/opened &&
       -s "$state/.step-ui-bootstrap" && -f /inventory/.step-ui-bootstrap &&
       ! -L /inventory/.step-ui-bootstrap ]] &&
        cmp -s "$state/.step-ui-bootstrap" /inventory/.step-ui-bootstrap ||
        fail "UI inventory is missing for this CA. Restore the matching ca-ui-data volume."
fi
if [[ -e /inventory/certs.db ]] && jq -e '.db.dataSource == "/home/step/pki/db"' "$state/config/ca.json" >/dev/null; then
    [[ -d "$state/db" && -n "$(ls -A "$state/db")" ]] ||
        fail "The CA issuance database is missing for this installation. Restore the matching ca-state volume."
fi
fingerprint=$(step certificate fingerprint "$state/certs/root_ca.crt")
if [[ -e "$connection" ]]; then
    jq -e --arg fp "$fingerprint" '.fingerprint == $fp' "$connection" >/dev/null ||
        fail "Saved client credentials belong to a different root CA. Restore matching volumes."
fi

# Update only the selected hostname and the UI JWK provisioner's explicit maximum.
config="$state/config/ca.json"
updated=$(mktemp "$state/config/.ca.XXXXXXXX")
trap 'rm -f -- "$updated"' EXIT
cp -p "$config" "$updated"
jq --arg host "$BUNDLED_CA_HOST" --arg days "$days" '
    (if (.dnsNames | index($host)) == null then .dnsNames += [$host] else . end)
    | if $days != "" then
        if any(.authority.provisioners[]; .name == "step-ui" and .type == "JWK") then
            (.authority.provisioners[] | select(.name == "step-ui" and .type == "JWK").claims.maxTLSCertDuration) =
                ((($days | tonumber) * 24 | tostring) + "h")
        else error("missing step-ui JWK provisioner") end
      else . end' "$config" > "$updated"
if ! cmp -s "$config" "$updated"; then mv -f "$updated" "$config"; fi
maximum=$(jq -er '(.authority.provisioners[] | select(.name == "step-ui" and .type == "JWK").claims.maxTLSCertDuration)
    // .authority.claims.maxTLSCertDuration // "24h"' "$config")
bootstrap=""
if [[ -f "$state/.step-ui-bootstrap" ]]; then
    bootstrap=$(cat "$state/.step-ui-bootstrap")
fi
jq -n --arg bootstrap "$bootstrap" --arg fingerprint "$fingerprint" --arg maximum "$maximum" --rawfile password "$state/secrets/provisioner-password" \
    '{bootstrap: $bootstrap, fingerprint: $fingerprint, max_duration: $maximum, password: ($password | rtrimstr("\n"))}' > "$connection.new"
chmod 0400 "$connection.new"
chown "$STEP_UI_UID:$STEP_UI_GID" "$connection.new"
mv -f "$connection.new" "$connection"
echo "Step CA is initialized. Root fingerprint: $fingerprint"
