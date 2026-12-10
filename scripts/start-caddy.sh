#!/bin/sh
set -eu
case "$(cat /managed/mode)" in
    files) ;;
    step-ca)
        export STEP_UI_CERT_FILE=/managed/leaf/site.pem STEP_UI_KEY_FILE=/managed/leaf/site.pem
        # The backend atomically replaces the whole pair. Retry a failed reload
        # while Caddy continues serving the previous configuration.
        last=$(sha256sum "$STEP_UI_CERT_FILE")
        (
            while sleep 5; do
                current=$(sha256sum "$STEP_UI_CERT_FILE") || continue
                if [ "$current" != "$last" ] && caddy reload --force --config /etc/caddy/Caddyfile --adapter caddyfile; then
                    last=$current
                fi
            done
        ) &
        ;;
    *) echo 'Invalid TLS initialization state' >&2; exit 1 ;;
esac
exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile
