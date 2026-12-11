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
case "$mode" in
    auto)
        mode=step-ca
        for file in /supplied/cert.pem /supplied/privkey.pem; do
            if [ -e "$file" ] || [ -L "$file" ]; then mode=files; fi
        done ;;
    files|step-ca) ;;
    *) echo 'STEP_UI_TLS_MODE must be auto, step-ca or files.' >&2; exit 1 ;;
esac
if [ "$mode" = files ]; then
    if [ ! -f /supplied/cert.pem ] || [ ! -s /supplied/cert.pem ] || \
       [ ! -f /supplied/privkey.pem ] || [ ! -s /supplied/privkey.pem ]; then
        echo 'Provide both tls/cert.pem and tls/privkey.pem, or select STEP_UI_TLS_MODE=step-ca.' >&2
        exit 1
    fi
else
    mkdir -p /managed/leaf
    chown "$1" /managed/leaf
    chmod 0700 /managed/leaf
fi
printf '%s\n' "$mode" > /managed/.mode-new
chmod 0444 /managed/.mode-new
mv -f /managed/.mode-new /managed/mode
