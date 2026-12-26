#!/bin/sh
# Only new, empty volumes can acquire an owner. Never fix existing permissions.
set -eu
umask 077
owner=${STEP_UI_UID:-1000}:${STEP_UI_GID:-1000}
case "$owner" in *[!0-9:]*|0*|*:0*|*:*:*) exit 1 ;; esac
prepare_volume() {
    entries=$(ls -A "$1")
    if [ -z "$entries" ]; then
        chmod 0700 "$1"
        chown "$owner" "$1"
    fi
    [ "$(stat -c '%u:%g:%a' "$1")" = "$owner:700" ] || {
        echo 'Restore the matching private volume and original UID/GID.' >&2
        exit 1
    }
}
# Compose creates empty directories only for absent short bind sources.
# A legacy witness is a file, including an interrupted empty file.
check_history() {
    for witness in /history /history-pending; do
        [ -d "$witness" ] && entries=$(ls -A "$witness") && [ -z "$entries" ] || {
            echo 'Previous installation detected. Restore the original project and volumes.' >&2
            exit 1
        }
    done
}
if [ "$#" -gt 0 ]; then
    if [ "$1" = auto ]; then check_history; fi
    prepare_volume /app/state
    if [ "$1" = auto ]; then
        entries=$(ls -A /external)
        [ -z "$entries" ] || { echo 'Use the existing inventory Compose file.' >&2; exit 1; }
        prepare_volume /app/data
        # The host witness survives accidental removal of both named volumes.
        if [ ! -e /guard/external ]; then
            for dir in /guard /app/state /app/data; do
                entries=$(ls -A "$dir")
                [ -z "$entries" ] || exit 1
            done
            set -C
            cat /proc/sys/kernel/random/uuid > /app/data/.step-ui-bootstrap
            chown "$owner" /app/data/.step-ui-bootstrap
            printf '%s %s\n' "$PROJECT" "$(cat /app/data/.step-ui-bootstrap)" > /guard/external
            sync
        fi
        id=$(cat /app/data/.step-ui-bootstrap)
        [ -n "$id" ] && [ "$(cat /guard/external)" = "$PROJECT $id" ] || {
            echo 'Restore the matching external panel volumes and project.' >&2
            exit 1
        }
    fi
fi
