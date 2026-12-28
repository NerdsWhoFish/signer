#!/usr/bin/env bash
set -euo pipefail
umask 077

unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
dir=$(mktemp -d)
container=
cleanup() {
    if [[ -n "$container" ]]; then
        docker rm -f "$container" >/dev/null 2>&1 || true
    fi
    rm -f "$dir/signer" "$dir/smoke.sh"
    rmdir "$dir"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

arch=$(docker version --format '{{.Server.Arch}}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C "$here/../.." build -o "$dir/signer" ./cmd/signer
chmod 755 "$dir/signer"
cp "$here/smoke.sh" "$dir/smoke.sh"
chmod 644 "$dir/smoke.sh"
image=$(docker build -q - <<'DOCKER'
FROM alpine:3.25
RUN apk add --no-cache expect git gnupg openssh-client \
    && adduser -D -u 1000 -H -h /work fixture
ENV HOME=/work
USER fixture
DOCKER
)

# Loopback connects Signer to itself. No host sockets or keys enter the fixture.
container=$(docker create --init --network none \
    --tmpfs /work:exec,mode=0700,uid=1000,gid=1000 "$image" timeout -k 5s 120s sh /tmp/smoke.sh)
docker cp "$dir/signer" "$container:/usr/local/bin/signer"
docker cp "$dir/smoke.sh" "$container:/tmp/smoke.sh"
docker start "$container" >/dev/null
docker logs --follow "$container"
status=$(docker wait "$container")
if (( status != 0 )); then
    exit "$status"
fi
