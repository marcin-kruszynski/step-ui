#!/bin/sh
set -eu
umask 077
case "$STEP_UI_HTTPS_BIND" in
    127.*:*|'[::1]:'*)
        if [ "${STEP_UI_LAN_REQUESTED:-}" = 1 ]; then
            echo 'STEP_UI_HTTPS_BIND selects loopback. Remove it or choose a LAN binding.' >&2; exit 1
        fi ;;
    *)
        if [ "${STEP_UI_LOOPBACK_REQUESTED:-}" = 1 ]; then
            echo 'STEP_UI_HTTPS_BIND selects a LAN binding. Remove it or choose loopback.' >&2; exit 1
        fi
        case "$STEP_UI_HOST" in
            localhost|*.localhost|127.*|0.0.0.0|::1|'[::1]')
                echo 'Set STEP_UI_HOST to the server DNS name or LAN IP, or run setup configure.' >&2; exit 1 ;;
        esac ;;
esac
mode=${STEP_UI_TLS_MODE:-auto}
test ! -L /managed/mode
test ! -L /managed/leaf
if [ -e /managed/mode ]; then
    previous=$(cat /managed/mode)
    case "$previous" in files|step-ca) ;; *) echo "Restore the saved TLS mode." >&2; exit 1 ;; esac
fi
cert=/supplied/${STEP_UI_TLS_CERT_FILE:-cert.pem}
key=/supplied/${STEP_UI_TLS_KEY_FILE:-privkey.pem}
case "$mode" in
    auto)
        mode=step-ca
        if [ -n "${STEP_UI_TLS_CERT_FILE:-}${STEP_UI_TLS_KEY_FILE:-}" ] || [ "${previous:-}" = files ]; then mode=files; fi
        for file in "$cert" "$key"; do
            if [ -e "$file" ] || [ -L "$file" ]; then mode=files; fi
        done ;;
    files|step-ca) ;;
    *) echo 'STEP_UI_TLS_MODE must be auto, step-ca or files.' >&2; exit 1 ;;
esac
if [ "${STEP_UI_TLS_MODE:-auto}" = auto ] && [ "$mode" = step-ca ]; then
    case "$STEP_UI_HTTPS_BIND" in 127.*:*|'[::1]:'*) ;; *) echo "Choose step-ca explicitly for LAN HTTPS." >&2; exit 1 ;; esac
fi
if [ ! -e /managed/mode ]; then
    # A first initialization may have stopped immediately after mkdir.
    entries=$(find /managed -mindepth 1 -maxdepth 1 -print)
    if [ -n "$entries" ]; then
        [ "$mode" = step-ca ] && [ "$entries" = /managed/leaf ] && [ ! -L /managed/leaf ] &&
            [ -d /managed/leaf ] && contents=$(find /managed/leaf -mindepth 1 -maxdepth 1 -print) && [ -z "$contents" ] ||
            { echo "Restore missing TLS mode." >&2; exit 1; }
    fi
fi
if [ "$mode" = files ]; then
    if [ ! -f "$cert" ] || [ ! -s "$cert" ] || \
       [ ! -f "$key" ] || [ ! -s "$key" ]; then
        echo 'Provide both tls/cert.pem and tls/privkey.pem, or select STEP_UI_TLS_MODE=step-ca.' >&2
        exit 1
    fi
    STEP_UI_TLS_HOST="$STEP_UI_HOST" ./main check-tls
else
    mkdir -p /managed/leaf
    chown "$1" /managed/leaf
    chmod 0700 /managed/leaf
fi
# A restart must not replace the inode that authorizes the first signature.
if [ "${previous:-}" = "$mode" ]; then exit 0; fi
cd /managed
test ! -L .mode-new
if [ "$mode" = step-ca ] && [ "${previous:-}" = files ] && [ -z "$(ls -A leaf)" ]; then
    test ! -L .issue
    mkdir -p .issue
    chown "$1" .issue
    chmod 0700 .issue
    if [ -e .issue/ready ]; then
        test ! -L .issue/ready
        test .issue/ready -ef .mode-new
        test "$(cat .mode-new)" = step-ca
        test "$(ls -A .issue)" = ready
    else
        test -z "$(ls -A .issue)"
        rm -f .mode-new
        printf '%s\n' "$mode" > .mode-new
        chmod 0444 .mode-new
        ln .mode-new .issue/ready
    fi
else
    rm -f .mode-new
    printf '%s\n' "$mode" > .mode-new
    chmod 0444 .mode-new
fi
mv -f .mode-new mode
