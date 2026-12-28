#!/usr/bin/env bash
set -euo pipefail

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

goreleaser check
goreleaser release --snapshot --clean --skip=sign
(cd dist && shasum -a 256 -c checksums.txt)
version=$(jq -er .version dist/metadata.json)

fixture_values=(
    --set-string image.digest=sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    --set-string config.existingSecret=fixture-config
    --set-string policy.existingClaim=fixture-policy
)
helm lint --strict charts/signer "${fixture_values[@]}"
helm template fixture charts/signer "${fixture_values[@]}" > "$scratch/chart.yaml"

require_value() {
    local field=$1 value=$2 expected=$3
    if helm template fixture charts/signer "${fixture_values[@]}" \
        --set-string "$field=$value" > "$scratch/chart-error" 2>&1; then
        echo "Helm accepted an invalid $field" >&2
        return 1
    fi
    if ! grep -F "$expected" "$scratch/chart-error"; then
        cat "$scratch/chart-error" >&2
        return 1
    fi
}
require_value image.digest mutable-tag 'image.digest must be a sha256 image digest'
require_value config.existingSecret '' 'config.existingSecret is required'
require_value policy.existingClaim '' 'policy.existingClaim is required'

stage_config=$(yq -er '
    select(.kind == "Deployment") | .spec.template.spec.initContainers[0].args[0]
' "$scratch/chart.yaml")

for arch in amd64 arm64; do
    archive="dist/signer_${version}_linux_${arch}.tar.gz"
    image="ghcr.io/nerdswhofish/signer:v${version}-${arch}"
    runtime=(
        --rm --platform "linux/$arch" --network none --read-only
        --cap-drop ALL --security-opt no-new-privileges
        --tmpfs "/run/signer:mode=0700,uid=10001,gid=10001"
    )

    archive_hash=$(tar -xOf "$archive" signer | shasum -a 256 | cut -d ' ' -f1)
    image_hash=$(docker run "${runtime[@]}" --entrypoint sha256sum "$image" /usr/bin/signer | cut -d ' ' -f1)
    if [[ -z "$archive_hash" || "$archive_hash" != "$image_hash" ]]; then
        echo "The $arch image binary differs from the archive binary" >&2
        exit 1
    fi

    docker run "${runtime[@]}" "$image" help admin > /dev/null
    docker run "${runtime[@]}" --entrypoint /bin/sh "$image" -ec '
        test "$(id -u)" = 10001
        test "$(id -g)" = 10001
        test -w /run/signer
        GNUPGHOME=$(mktemp -d "$HOME/gnupg.XXXXXXXX")
        export GNUPGHOME
        gpg --version
        gpgconf --launch gpg-agent
        gpg-connect-agent /bye
        gpgconf --kill gpg-agent
    '
    {
        cat <<'FIXTURE'
printf '{}\n' > /input/server.json
printf 'fixture\n' > /input/worker.bundle
FIXTURE
        printf '%s\n' "$stage_config"
        cat <<'CHECK'
test "$(stat -c '%a %u' /stage/private)" = '700 10001'
test "$(stat -c '%a %u' /stage/private/server.json)" = '600 10001'
test "$(stat -c '%a %u' /stage/private/worker.bundle)" = '600 10001'
cmp /input/server.json /stage/private/server.json
cmp /input/worker.bundle /stage/private/worker.bundle
CHECK
    } | docker run -i "${runtime[@]}" --tmpfs /input:mode=0777 \
        --tmpfs /stage:mode=0777 --entrypoint /bin/sh "$image" -e
    echo "Verified linux/$arch release binary, runtime, and config staging"
done
