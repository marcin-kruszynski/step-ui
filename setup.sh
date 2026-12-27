#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
usage() {
    echo 'Usage: ./setup.sh [--with-ca] [--https] [--lan|--loopback] [--override FILE] [--no-build] [ACTION]'
    echo 'Actions: up (default), new (first installation), configure (existing 4.x), down, stop, status, logs, admin, doctor, migrate, pull, fingerprint, test-issuance'
}

retire_deselected_services() {
    local containers id service
    local -a retire=()
    services=$("${compose[@]}" config --services)
    containers=$("${compose[@]}" ps -a --orphans --no-trunc --format '{{.ID}} {{.Service}}')
    while read -r id service; do
        case "$service" in
            caddy|init-tls|step-ca|init-ca)
                if ! grep -Fxq "$service" <<< "$services"; then retire+=("$id"); fi ;;
        esac
    done <<< "$containers"
    if ! grep -Fxq step-ca <<< "$services" && [[ ! -e data ]]; then
        (umask 077; mkdir data)
    fi
    if ((${#retire[@]})); then
        docker stop "${retire[@]}"
        docker rm "${retire[@]}"
    fi
}

# Keep saved selections. With both files present the launcher still uses its legacy base.
legacy_default() {
    [[ -f compose.yml && -z ${COMPOSE_FILE:-} ]] || return 0
    local selection
    local -a options
    selection=$(python3 -IB scripts/preflight.py legacy-default "$@")
    if [[ "$selection" != saved ]]; then
        read -r -a options <<< "$selection"
        compose+=("${options[@]}")
    fi
}

preflight() {
    python3 -IB scripts/preflight.py "${1:-check}" "${compose[@]:2}"
}

start_ui() {
    if [[ "$action" == new ]]; then preflight new; else preflight reserve; fi
    local services
    retire_deselected_services
    local -a focus=()
    if grep -Fxq step-ca <<< "$services"; then
        "${compose[@]}" up -d --no-build --pull never step-ui || { preflight reconcile; return 1; }
        focus=(--no-deps step-ui)
    fi
    if ! "${compose[@]}" up -d --no-build --pull never --wait --wait-timeout 120 "${focus[@]}"; then
        preflight reconcile
        return 1
    fi
    preflight record
    if ! $no_build; then
        local -a tty=()
        if [[ ! -t 0 || ! -t 1 ]]; then tty=(-T); fi
        exec "${compose[@]}" exec "${tty[@]}" step-ui ./main setup
    fi
}

https=false
bundled=false
lan=false
loopback=false
no_build=false
raw=false
action=
override=
while (($#)); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --with-ca) bundled=true ;;
        --https) https=true ;;
        --lan) lan=true ;;
        --loopback) loopback=true ;;
        --no-build) no_build=true ;;
        --override)
            [[ $# -ge 2 && -n "$2" && -z "$override" ]] || { usage >&2; exit 2; }
            override=$2
            shift ;;
        --) raw=true; shift; break ;;
        new|configure|up|down|stop|status|logs|admin|doctor|migrate|pull|fingerprint|test-issuance)
            [[ -z "$action" ]] || { usage >&2; exit 2; }
            action=$1 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

if $lan && $loopback; then
    echo 'Choose either --lan or --loopback.' >&2
    exit 2
fi

if [[ "$action" == configure || ( "$action" == new && "$no_build" == false ) ]]; then
    if $no_build || $raw; then usage >&2; exit 2; fi
    args=()
    if [[ "$action" == new ]]; then args+=(--new); fi
    if $bundled; then args+=(--with-ca); fi
    if $https; then args+=(--https); fi
    if $lan; then args+=(--lan); fi
    if $loopback; then args+=(--loopback); fi
    if [[ -n "$override" ]]; then args+=(--override "$override"); fi
    compose=(docker compose)
    if [[ -n "$override" ]]; then compose+=(-f docker-compose.yml -f "$override"); fi
    if [[ -z "$override" ]]; then legacy_default; fi
    preflight legacy
    python3 -IB scripts/configure.py "${args[@]}"
    # Apply the answers just saved, even if the terminal has older values.
    unset COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE \
        STEP_UI_BIND_ADDRESS STEP_UI_LAN_REQUESTED STEP_UI_LOOPBACK_REQUESTED STEP_UI_HOST STEP_UI_TLS_MODE \
        STEP_UI_PORT STEP_UI_API_PORT STEP_UI_HTTPS_PORT STEP_UI_HTTPS_BIND BUNDLED_CA_BIND \
        BUNDLED_CA_HOST BUNDLED_CA_PORT BUNDLED_CA_MAX_CERT_DAYS CA_URL CA_ROOT_FINGERPRINT PROVISIONER_NAME \
        PROVISIONER_PASSWORD STEP_UI_ORIGIN CORS_ALLOWED_ORIGIN API_URL NEXT_PUBLIC_API_URL
    compose=(docker compose)
    legacy_default
    start_ui
    exit 0
fi

if $lan; then
    export STEP_UI_BIND_ADDRESS=0.0.0.0 STEP_UI_LAN_REQUESTED=1 STEP_UI_LOOPBACK_REQUESTED=0
elif $loopback; then
    export STEP_UI_BIND_ADDRESS=127.0.0.1 STEP_UI_LAN_REQUESTED=0 STEP_UI_LOOPBACK_REQUESTED=1
    export STEP_UI_HOST="${STEP_UI_HOST:-localhost}"
fi

compose=(docker compose)
if ! $bundled && ! $https && [[ -n "$override" ]]; then
    # Compose resolves its own dotenv syntax, including the wizard's saved file list.
    selected=$(docker compose -f docker-compose.yml config --environment | sed -n '/^COMPOSE_FILE=/p; /^COMPOSE_PATH_SEPARATOR=/p')
    files=docker-compose.yml
    separator=:
    while IFS='=' read -r key value; do
        case "$key" in
            COMPOSE_FILE) files=${value:-docker-compose.yml} ;;
            COMPOSE_PATH_SEPARATOR) separator=${value:-:} ;;
        esac
    done <<< "$selected"
    export COMPOSE_PATH_SEPARATOR="$separator" COMPOSE_FILE="$files$separator$override"
elif $bundled || $https; then
    compose+=(-f docker-compose.yml)
    if $https; then compose+=(-f docker-compose.https.yml); fi
    if $bundled; then compose+=(-f docker-compose.ca.yml); fi
    if [[ -n "$override" ]]; then compose+=(-f "$override"); fi
elif ! $raw; then
    legacy_default
fi
# Keep diagnostic access without a second path to start or replace services.
if $raw; then
    [[ -z "$action" && "$no_build" == false ]] || { usage >&2; exit 2; }
    raw_files=()
    explicit=false
    while (($# >= 2)); do
        case "$1" in
            -f|--file|-p|--project-name|--env-file|--profile|--project-directory)
                if [[ $1 == -f || $1 == --file ]]; then explicit=true; fi
                raw_files+=("$1" "$2")
                shift 2 ;;
            *) break ;;
        esac
    done
    case "${1:-}" in
        config|version|logs|ps|images|top) ;;
        *) echo "Only Compose diagnostics are allowed after --. Use doctor before up." >&2; exit 2 ;;
    esac
    if ! $explicit && ! $https && ! $bundled && [[ -z "$override" ]]; then
        legacy_default "${raw_files[@]}"
    fi
    compose+=("${raw_files[@]}")
    exec "${compose[@]}" "$@"
fi
action=${action:-up}
if $no_build && [[ "$action" != up && "$action" != new ]]; then usage >&2; exit 2; fi

case "$action" in
    pull) preflight fetch; exit ;;
    stop|status|logs) preflight diagnostics ;;
    *) preflight ;;
esac
case "$action" in
    down|stop) exec "${compose[@]}" "$action" ;;
    status) exec "${compose[@]}" ps -a ;;
    logs) exec "${compose[@]}" logs --tail=100 ;;
    doctor|migrate) preflight "$action"; exit ;;
    admin) exec "${compose[@]}" exec step-ui ./main admin create ;;
    fingerprint|test-issuance) exec "${compose[@]}" exec -T step-ui ./main "$action" ;;
esac

docker compose version >/dev/null
if ! $bundled && [[ ! -f .env && -z "${CA_URL:-}" && -z "$override" && -z "${COMPOSE_ENV_FILES:-}" && -z "${COMPOSE_FILE:-}" ]]; then
    echo "Restore the complete set and .env. Use new only for a first installation."
    exit 1
fi
start_ui
