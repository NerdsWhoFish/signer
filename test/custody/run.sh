#!/usr/bin/env bash
set -euo pipefail
umask 077

unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
container=
cleanup() {
    if [[ -n "$container" ]]; then
        docker stop -t 1 "$container" >/dev/null || echo "Check container $container" >&2
    fi
    rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

arch=$(docker version --format '{{.Server.Arch}}')
image=$(docker build --platform "linux/$arch" -q - <<'DOCKER'
FROM alpine:3.25
RUN apk add --no-cache gnupg && mkdir -m 0700 /disk && chown 10001:10001 /disk
DOCKER
)
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go test -C "$root" -c -o "$tmp/custody.test" ./internal/custody

container=$(docker run --rm -d --network none --read-only \
    --tmpfs /work:exec,uid=10001,gid=10001,mode=0700 \
    --tmpfs /run/signer:uid=10001,gid=10001,mode=0700 \
    -v /disk \
    "$image" sleep 600)
docker exec -i -u 10001:10001 "$container" sh -ec \
    'umask 077; cat > /work/custody.test; chmod 0700 /work/custody.test' < "$tmp/custody.test"
docker exec -u 10001:10001 \
    -e SIGNER_TEST_CUSTODY_DIR=/work -e SIGNER_TEST_CUSTODY_RUNTIME=/run/signer \
    "$container" /work/custody.test -test.v -test.timeout=3m
