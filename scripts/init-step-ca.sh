#!/usr/bin/env bash
set -euo pipefail
umask 077

state=/state/pki
connection=/client/connection.json
fail() {
    printf 'Step CA: %s\n' "$*" >&2
    exit 1
}
[[ "$BUNDLED_CA_HOST" =~ ^[[:alnum:]][[:alnum:].-]*$ ]] ||
    fail "Use a DNS hostname or IPv4 address for BUNDLED_CA_HOST. Set its port separately with BUNDLED_CA_PORT."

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
    export STEPPATH=/home/step/pki
    mkdir -p "$STEPPATH/secrets"
    step crypto rand 64 --format hex > "$STEPPATH/secrets/ca-password"
    step crypto rand 64 --format hex > "$STEPPATH/secrets/provisioner-password"
    dns=(--dns "$BUNDLED_CA_HOST")
    for host in step-ca localhost 127.0.0.1; do
        [[ "$host" == "$BUNDLED_CA_HOST" ]] || dns+=(--dns "$host")
    done
    step ca init --deployment-type standalone --name "Step UI CA" \
        "${dns[@]}" \
        --address :9000 --with-ca-url https://step-ca:9000 --acme \
        --provisioner step-ui --provisioner-password-file "$STEPPATH/secrets/provisioner-password" \
        --password-file "$STEPPATH/secrets/ca-password"
    stage=$(mktemp -d /state/.bootstrap.XXXXXXXX)
    trap 'rm -rf -- "$stage"' EXIT
    cp -a "$STEPPATH/." "$stage/"
    chown -R 1000:1000 "$stage"
    mv -T "$stage" "$state"
fi

for file in config/ca.json certs/root_ca.crt certs/intermediate_ca.crt \
            secrets/intermediate_ca_key secrets/ca-password secrets/provisioner-password; do
    [[ -s "$state/$file" ]] || fail "Incomplete CA state ($file is missing). Restore the ca-state volume."
done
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
jq -n --arg fingerprint "$fingerprint" --arg maximum "$maximum" --rawfile password "$state/secrets/provisioner-password" \
    '{fingerprint: $fingerprint, max_duration: $maximum, password: ($password | rtrimstr("\n"))}' > "$connection.new"
chmod 0400 "$connection.new"
chown "$STEP_UI_UID:$STEP_UI_GID" "$connection.new"
mv -f "$connection.new" "$connection"
echo "Step CA is initialized. Root fingerprint: $fingerprint"
