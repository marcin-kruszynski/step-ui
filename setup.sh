#!/usr/bin/env bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
usage() {
    echo 'Usage: ./setup.sh [--with-ca] [--https] [--override FILE] [--no-build] [ACTION]'
    echo 'Actions: up (default), down, stop, status, logs, admin, pull, fingerprint, test-issuance'
}

https=false
bundled=false
no_build=false
raw=false
action=
override=
while (($#)); do
    case "$1" in
        --help|-h) usage; exit 0 ;;
        --with-ca) bundled=true ;;
        --https) https=true ;;
        --no-build) no_build=true ;;
        --override)
            [[ $# -ge 2 && -n "$2" && -z "$override" ]] || { usage >&2; exit 2; }
            override=$2
            shift ;;
        --) raw=true; shift; break ;;
        up|down|stop|status|logs|admin|pull|fingerprint|test-issuance)
            [[ -z "$action" ]] || { usage >&2; exit 2; }
            action=$1 ;;
        *) usage >&2; exit 2 ;;
    esac
    shift
done

compose=(docker compose)
if $bundled || $https || [[ -n "$override" ]]; then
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
if $https && [[ -z "$override" ]] && [[ ! -s tls/cert.pem || ! -s tls/privkey.pem ]]; then
    echo "HTTPS requires tls/cert.pem (server chain) and tls/privkey.pem. See README.md." >&2
    exit 1
fi
if $no_build; then
    exec "${compose[@]}" up -d --no-build --pull never
else
    "${compose[@]}" up -d --build
fi
exec "${compose[@]}" exec backend ./main setup
