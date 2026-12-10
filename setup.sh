#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
usage() {
    echo 'Usage: ./setup.sh [--with-ca] [--https] [--lan] [--override FILE] [--no-build] [ACTION]'
    echo 'Actions: up (default), configure (guided start), down, stop, status, logs, admin, pull, fingerprint, test-issuance'
}

set_build_revision() {
    if [[ -z "${GIT_SHA:-}" ]] && GIT_SHA=$(git rev-parse --short=12 HEAD 2>/dev/null); then
        if [[ -n "$(git status --porcelain -- .)" ]]; then GIT_SHA+="-dirty"; fi
        export GIT_SHA
    fi
}

https=false
bundled=false
lan=false
no_build=false
raw=false
action=
override=
while (($#)); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --with-ca) bundled=true ;;
        --https) https=true ;;
        --lan) lan=true; https=true ;;
        --no-build) no_build=true ;;
        --override)
            [[ $# -ge 2 && -n "$2" && -z "$override" ]] || { usage >&2; exit 2; }
            override=$2
            shift ;;
        --) raw=true; shift; break ;;
        configure|up|down|stop|status|logs|admin|pull|fingerprint|test-issuance)
            [[ -z "$action" ]] || { usage >&2; exit 2; }
            action=$1 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

if ! $raw && ! $no_build && [[ ${action:-up} == up && -t 0 && -t 1 && ! -e .env &&
        -z "$override" && -z "${CA_URL:-}" && -z "${COMPOSE_FILE:-}" && -z "${COMPOSE_ENV_FILES:-}" ]]; then
    action=configure
fi
if [[ "$action" == configure ]]; then
    if $no_build || $raw; then usage >&2; exit 2; fi
    args=()
    if $bundled; then args+=(--with-ca); fi
    if $https; then args+=(--https); fi
    if $lan; then args+=(--lan); fi
    if [[ -n "$override" ]]; then args+=(--override "$override"); fi
    docker run --rm -it --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
        --user "$(id -u):$(id -g)" -v "$PWD:/workspace:z" -w /workspace \
        python:3.13-alpine python -IB scripts/configure.py "${args[@]}"
    # Apply the answers just saved, even if the terminal has older values.
    unset COMPOSE_FILE COMPOSE_PATH_SEPARATOR COMPOSE_ENV_FILES COMPOSE_DISABLE_ENV_FILE \
        STEP_UI_BIND_ADDRESS STEP_UI_LAN_REQUESTED STEP_UI_HOST STEP_UI_TLS_MODE \
        STEP_UI_PORT STEP_UI_API_PORT STEP_UI_HTTPS_PORT STEP_UI_HTTPS_BIND BUNDLED_CA_BIND \
        BUNDLED_CA_HOST BUNDLED_CA_PORT BUNDLED_CA_MAX_CERT_DAYS CA_URL CA_ROOT_FINGERPRINT PROVISIONER_NAME \
        PROVISIONER_PASSWORD STEP_UI_ORIGIN CORS_ALLOWED_ORIGIN API_URL NEXT_PUBLIC_API_URL
    # Retire only optional Step UI services deselected by the wizard.
    services=$(docker compose config --services)
    retire=()
    for service in caddy init-tls step-ca init-ca; do
        if ! grep -Fxq "$service" <<< "$services"; then retire+=("$service"); fi
    done
    if ((${#retire[@]})); then
        docker compose -f docker-compose.yml -f docker-compose.https.yml -f docker-compose.ca.yml rm -s -f "${retire[@]}"
    fi
    set_build_revision
    docker compose up -d --build
    exec docker compose exec backend ./main setup
fi

if $lan; then
    export STEP_UI_BIND_ADDRESS=0.0.0.0 STEP_UI_LAN_REQUESTED=1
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
fi
# Bash callers can pass an arbitrary Compose command after the separator.
if $raw; then
    [[ -z "$action" && "$no_build" == false ]] || { usage >&2; exit 2; }
    exec "${compose[@]}" "$@"
fi
action=${action:-up}
if $no_build && [[ "$action" != up ]]; then usage >&2; exit 2; fi

case "$action" in
    down|stop|pull) exec "${compose[@]}" "$action" ;;
    status) exec "${compose[@]}" ps -a ;;
    logs) exec "${compose[@]}" logs --tail=100 ;;
    admin) exec "${compose[@]}" exec backend ./main admin create ;;
    fingerprint|test-issuance) exec "${compose[@]}" exec -T backend ./main "$action" ;;
esac

docker compose version >/dev/null
if ! $bundled && [[ ! -f .env && -z "${CA_URL:-}" && -z "$override" && -z "${COMPOSE_ENV_FILES:-}" ]]; then
    (umask 077; cp example.env .env)
    echo "Fill in your CA settings in .env, then repeat the command."
    exit 0
fi
if $no_build; then
    exec "${compose[@]}" up -d --no-build --pull never
else
    set_build_revision
    "${compose[@]}" up -d --build
fi
exec "${compose[@]}" exec backend ./main setup
