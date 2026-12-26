#!/bin/bash
# Runs only in the networkless, short-lived official CA container.
set -Eeuo pipefail
umask 077
source /image/app/issuer/prepare-state.sh
fail() { echo "Incomplete or conflicting installation. Restore the matching stopped volumes." >&2; exit 1; }
trap fail ERR
[[ -z ${RETIRED:-} ]] || fail
if [[ $INSTALL == auto && -n ${EXTERNAL:-} ]]; then
    echo "External CA settings detected. Use the external Compose file." >&2
    exit 1
fi
exec 6</guard
flock -xn 6
exec 8</escrow
flock -xn 8
[[ -n "$PROJECT" && ( $INSTALL == auto || $INSTALL == existing ) ]] || fail
empty() { local entries; entries=$(ls -A "$1") || fail; [[ -z $entries ]]; }
regular() { [[ -f $1 && -s $1 && ! -L $1 ]]; }
tree() (
    cd "$1"
    [[ -z $(find . ! -type d ! -type f -print -quit) ]] || exit 1
    find . -print0 | sort -z | xargs -0 stat -c '%n %a %u %g %F'
    find . -type f -print0 | sort -z | xargs -0 -r sha256sum
)
clone() {
    tree "$1" > /tmp/before
    cp -a "$1" "$2"
    tree "$2" > /tmp/after
    cmp -s /tmp/before /tmp/after
    tree "$1" > /tmp/after
    cmp -s /tmp/before /tmp/after
    sync
}
check_key() {
    step crypto key public "$1" --password-file "$2" > /tmp/pub
    step crypto key public "$3" | cmp -s - /tmp/pub
}
check_pair() {
    local p=$1 c=$2 fp
    for f in config/ca.json certs/root_ca.crt certs/intermediate_ca.crt secrets/ca-password secrets/provisioner-password secrets/intermediate_ca_key; do
        regular "$p/$f" || fail
    done
    regular "$c" || fail
    fp=$(step certificate fingerprint "$p/certs/root_ca.crt")
    jq -e --arg fp "$fp" --rawfile pw "$p/secrets/provisioner-password" \
        '.fingerprint==$fp and .password==($pw|rtrimstr("\n"))' "$c" >/dev/null
    jq -e '.db.dataSource=="/home/step/pki/db" and .db.type=="badgerv2"' "$p/config/ca.json" >/dev/null
    check_key "$p/secrets/intermediate_ca_key" "$p/secrets/ca-password" "$p/certs/intermediate_ca.crt"
    step certificate verify "$p/certs/intermediate_ca.crt" --roots "$p/certs/root_ca.crt"
}
same_tree() {
    tree "$1" > /tmp/source
    tree "$2" > /tmp/backup
    cmp -s /tmp/source /tmp/backup
}
lock_source() {
    # Old Badger takes an exclusive flock on its DB directory. Keep it
    # until the verified clone and the offline root key have been published.
    regular /inventory/certs.db || fail
    [[ $(stat -c '%u:%g' /inventory) == "$owner" &&
       $(stat -c '%u:%g:%a' /old-client/connection.json) == "$owner:400" ]] || fail
    exec 7</old/pki/db
    flock -xn 7
    regular /old/pki/db/MANIFEST || fail
    check_pair /old/pki /old-client/connection.json
    db_id=$(stat -c '%d:%i' /old/pki/db)
    [[ $db_id == "$(stat -Lc '%d:%i' /proc/self/fd/7)" ]] || fail
}
import_ca() {
    clone /old /escrow/original
    clone /old-client /escrow/original-client
    clone /escrow/original/pki /escrow/work
    local k=/escrow/work/secrets
    if [[ -e $k/root_ca_key ]]; then
        empty /old-key || fail
        step crypto rand 64 --format hex > /escrow/root_ca_key-password
        step crypto change-pass "$k/root_ca_key" --password-file "$k/ca-password" \
            --new-password-file /escrow/root_ca_key-password --out /escrow/root_ca_key
        chmod 0400 /escrow/root_ca_key{,-password}
        rm "$k/root_ca_key"
    else
        clone /old-key /escrow/original-key
        cp -a /escrow/original-key/root_ca_key{,-password} /escrow/
    fi
    check_key /escrow/root_ca_key /escrow/root_ca_key-password /escrow/work/certs/root_ca.crt
    clone /escrow/work /state/pki
    cp -a /escrow/original-client/connection.json /client/
    cmp -s /old-client/connection.json /client/connection.json
    tree /old > /tmp/original
    tree /escrow/original > /tmp/saved
    cmp -s /tmp/original /tmp/saved
    rm -rf /escrow/work
}
if [[ $INSTALL == existing ]]; then
    lock_source
else
    check_history
fi
if [[ ! -e /escrow/ready ]]; then
    for d in /guard /escrow /state /client /store; do empty "$d" || fail; done
    prepare_volume /store
    if [[ $INSTALL == existing ]]; then
        import_ca
    else
        for d in /external /old /old-key /old-client /inventory; do empty "$d" || fail; done
        prepare_volume /inventory
        cat /proc/sys/kernel/random/uuid > /inventory/.step-ui-bootstrap
        chown "$owner" /inventory/.step-ui-bootstrap
        bash /image/app/issuer/bootstrap.sh
    fi
    sync
    printf '%s %s\n' "$PROJECT" "$INSTALL" > /guard/project
    step certificate fingerprint /state/pki/certs/root_ca.crt > /guard/root
    cp /guard/project /escrow/ready.new
    mv /escrow/ready.new /escrow/ready
    sync
fi
[[ $(cat /escrow/ready) == "$PROJECT $INSTALL" && ! -e /state/pki/secrets/root_ca_key ]] || fail
[[ $(stat -c '%u:%g:%a' /client/connection.json) == "$owner:400" &&
   $(stat -c '%u:%g:%a' /store) == "$owner:700" ]] || fail
cmp -s /guard/project /escrow/ready
step certificate fingerprint /state/pki/certs/root_ca.crt | cmp -s - /guard/root
check_pair /state/pki /client/connection.json
check_key /escrow/root_ca_key /escrow/root_ca_key-password /state/pki/certs/root_ca.crt
if [[ $INSTALL == auto ]]; then
    regular /inventory/.step-ui-bootstrap || fail
    cmp -s /inventory/.step-ui-bootstrap /state/pki/.step-ui-bootstrap
else
    regular /inventory/certs.db || fail
    same_tree /old /escrow/original
    same_tree /old-client /escrow/original-client
    if [[ -d /escrow/original-key ]]; then
        same_tree /old-key /escrow/original-key
    else
        empty /old-key || fail
    fi
    [[ $db_id == "$(stat -c '%d:%i' /old/pki/db)" ]] || fail
    cmp -s /old/pki/certs/root_ca.crt /state/pki/certs/root_ca.crt
    cmp -s /old-client/connection.json /client/connection.json
fi
if [[ -e /store/current || $INSTALL == existing ]]; then
    regular /state/pki/db/MANIFEST || fail
fi
if [[ -e /store/current ]]; then
    regular /store/current/store/data/certs.db || fail
    link=$(cat /store/current/link)
    [[ $link =~ ^[.]step-ui-link-[a-f0-9-]{36}$ && -d /inventory/$link ]] || fail
elif compgen -G '/inventory/.step-ui-link-*' >/dev/null; then
    [[ -d /store/prepared ]] || fail
fi
