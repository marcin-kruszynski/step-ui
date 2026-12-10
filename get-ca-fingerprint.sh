#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
    echo "Usage: $0 <trusted-root.crt | https://already-trusted-ca:9000>" >&2
    exit 1
fi

fingerprint() {
    openssl x509 -noout -fingerprint -sha256 |
        cut -d= -f2 | tr -d ':' | tr '[:upper:]' '[:lower:]'
}

if [[ $1 == https://* ]]; then
    value=$(curl --fail --silent --show-error --proto '=https' "${1%/}/roots.pem" | fingerprint)
else
    value=$(fingerprint < "$1")
fi
printf 'CA_ROOT_FINGERPRINT=%s\n' "$value"
