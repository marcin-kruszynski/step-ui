#!/bin/sh
# Runs inside the Docker builder. Only the version and public Git refs are mounted.
set -eu
mkdir -p /build-info
version=$(cat /source/VERSION)
test "${APP_VERSION:-$version}" = "$version"
revision=${GIT_SHA:-}
if [ -z "$revision" ] && [ -f /source/.git/HEAD ]; then
    head=$(cat /source/.git/HEAD)
    case "$head" in
        'ref: refs/'*)
            ref=${head#ref: }
            if [ -f "/source/.git/$ref" ]; then
                revision=$(cat "/source/.git/$ref")
            elif [ -f /source/.git/packed-refs ]; then
                revision=$(awk -v ref="$ref" '$2 == ref {print $1; exit}' /source/.git/packed-refs)
            fi ;;
        *) revision=$head ;;
    esac
    revision=$(printf '%.12s' "$revision")
fi
printf '%s\n' "$version" > /build-info/version
printf '%s\n' "${revision:-source archive}" > /build-info/commit
printf '%s\n' "${BUILD_DATE:-$(date -u +%Y-%m-%dT%H:%M:%SZ)}" > /build-info/build_date
