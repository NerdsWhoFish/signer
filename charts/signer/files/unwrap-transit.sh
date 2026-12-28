#!/bin/sh
set -eu
set -o pipefail
umask 077

test -s /auth/ca.crt
test -s /auth/token
test "$(stat -c '%u:%g:%a' /stage/private)" = 10001:10001:700

# Only this init container mounts the JWT. A three-use token covers one startup.
BAO_TOKEN=$(bao write -field=token auth/kubernetes/login role="$BAO_ROLE" jwt=@/auth/token)
test -n "$BAO_TOKEN"
export BAO_TOKEN
for name in pepper worker-passphrase host; do
    target="/stage/private/$name"
    bao write -field=plaintext "transit/decrypt/$TRANSIT_KEY" "ciphertext=@/wrapped/$name" |
        base64 -d > "$target"
    test -s "$target"
    test "$(stat -c '%u:%g:%a' "$target")" = 10001:10001:600
done
unset BAO_TOKEN
test "$(wc -c < /stage/private/pepper)" -eq 32
