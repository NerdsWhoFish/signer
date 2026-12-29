#!/usr/bin/env bash
set -euo pipefail

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

install_block=$(awk '/^```sh$/ {show=1; next} show && /^```$/ {exit} show' docs/distribution.md)
(
    cd "$scratch"
    archive=signer_fixture_linux_amd64.tar.gz
    printf 'fixture' > extracted
    tar -czf "$archive" extracted
    rm extracted
    export PATH="$PWD:$PATH"
    valid=$(shasum -a 256 "$archive")
    export archive
    for scenario in signature checksum missing duplicate prefix valid; do
        ln -sf "$(type -P true)" cosign
        printf '%s\n' "$valid" > checksums.txt
        case "$scenario" in
            signature) ln -sf "$(type -P false)" cosign ;;
            checksum) printf '%064d  %s\n' 0 "$archive" > checksums.txt ;;
            missing) : > checksums.txt ;;
            duplicate) printf '%s\n' "$valid" >> checksums.txt ;;
            prefix) printf '%s.extra\n' "$valid" > checksums.txt ;;
        esac
        if bash -c "$install_block"; then
            [[ $scenario == valid && $(cat extracted) == fixture ]]
        else
            [[ $scenario != valid && ! -e extracted ]]
        fi
    done
)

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
require_value readiness.mode other 'readiness.mode must be tcp or loopback'
require_value policy.seedSecret fixture-config 'requires config.keys excluding policy.db'
require_value policy.requireExisting true 'policy.requireExisting must be a boolean'
require_value production true 'production and transit.enabled must be booleans'
require_value config.keys '{host}' 'config.keys must include server.json'
require_value config.keys '{server.json,../host}' 'config.keys must contain flat filenames'

pod_spec() {
    yq -o=json 'select(.kind == "Deployment") | .spec.template.spec' "$1"
}
pod_spec "$scratch/chart.yaml" | jq -e '
    (.initContainers | length == 1) and
    (.containers[0].args == ["serve","--config","/etc/signer/server.json"]) and
    (.containers[0].readinessProbe == {tcpSocket: {port: "ssh"}}) and
    (.containers[0].env == null) and
    (.containers[0].volumeMounts[] | select(.name == "policy") | .subPath == null) and
    (.volumes[] | select(.name == "config-source") | .secret.items == null)
' >/dev/null

seed_values=(
    "${fixture_values[@]}"
    --set-string policy.seedSecret=fixture-config
    --set-string 'config.keys={server.json,host}'
    --set-string readiness.mode=loopback
    --set-string telemetry.otlpEndpoint=https://collector.example.org
)
helm template fixture charts/signer "${seed_values[@]}" > "$scratch/seed.yaml"
pod_spec "$scratch/seed.yaml" | jq -e '
    .containers[0] as $server |
    (.initContainers | map(.name) == ["seed-policy","stage-config"]) and
    (.initContainers[0].image == $server.image) and
    ($server.volumeMounts[] | select(.name == "policy") | .subPath == "private") and
    ($server.readinessProbe.tcpSocket == null) and
    ($server.readinessProbe.exec.command[2] | contains("127.0.0.1") and contains("POD_IP")) and
    ($server.env[] | select(.name == "SIGNER_OTLP_ENDPOINT") | .value == "https://collector.example.org") and
    ($server.env[] | select(.name == "POD_IP") | .valueFrom.fieldRef.fieldPath == "status.podIP") and
    (.volumes[] | select(.name == "config-source") | .secret.items | map(.key) == ["server.json","host"]) and
    (.volumes[] | select(.name == "policy-seed") | .secret.items == [{key:"policy.db",path:"policy.db"}])
' >/dev/null
seed_policy=$(pod_spec "$scratch/seed.yaml" | jq -er '.initContainers[0].args[0]')
seed_mode=$(pod_spec "$scratch/seed.yaml" | jq -er '.initContainers[0].args[2]')

restore_values=("${fixture_values[@]}" --set policy.requireExisting=true)
helm template fixture charts/signer "${restore_values[@]}" \
    --set-string 'config.keys={server.json,host}' > "$scratch/restore.yaml"
pod_spec "$scratch/restore.yaml" | jq -e '
    .containers[0] as $server |
    (.initContainers | map(.name) == ["require-policy","stage-config"]) and
    (.initContainers[0].image == $server.image) and
    (.initContainers[0].volumeMounts == [{name:"policy",mountPath:"/policy",readOnly:true}]) and
    ($server.volumeMounts[] | select(.name == "policy") | .subPath == "private") and
    ([.volumes[].name] | index("policy-seed") == null) and
    (.volumes[] | select(.name == "config-source") | .secret.items | map(.key) == ["server.json","host"])
' >/dev/null
restore_policy=$(pod_spec "$scratch/restore.yaml" | jq -er '.initContainers[0].args[0]')
restore_mode=$(pod_spec "$scratch/restore.yaml" | jq -er '.initContainers[0].args[2]')
if helm template fixture charts/signer "${seed_values[@]}" --set policy.requireExisting=true \
    > "$scratch/restore-error" 2>&1; then
    echo 'Restore mode accepted a policy seed' >&2
    exit 1
fi
grep -F 'policy.requireExisting is incompatible with policy.seedSecret' "$scratch/restore-error"
for keys in '[]' '["server.json","policy.db"]'; do
    if helm template fixture charts/signer "${restore_values[@]}" --set-json "config.keys=$keys" \
        > "$scratch/restore-error" 2>&1; then
        echo "Restore mode accepted unsafe config keys: $keys" >&2
        exit 1
    fi
    grep -F 'policy.requireExisting requires config.keys excluding policy.db' "$scratch/restore-error"
done

transit_values=(
    "${fixture_values[@]}"
    --set transit.enabled=true
    --set 'config.keys={server.json,working-subkeys.gpg,ssh.pub}'
    --set-string transit.address=https://openbao.example.org:8200
    --set-string transit.image=example.org/bao@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    --set-string transit.caConfigMap=test-ca
    --set-string transit.serviceAccount=test-auth
    --set-string transit.audience=test-audience
    --set-string transit.role=test-role
    --set-string transit.key=test-key
    --set-string transit.wrappedSecret=wrapped
)
helm template fixture charts/signer "${transit_values[@]}" > "$scratch/transit.yaml"
production_values=(
    "${transit_values[@]}" --set production=true --set policy.requireExisting=true
    --set proxyTLS.existingSecret=proxy-server
)
helm template fixture charts/signer "${production_values[@]}" > "$scratch/production.yaml"
memory_guard=$(cat charts/signer/files/check-memory.sh)
pod_spec "$scratch/production.yaml" | jq -e --arg guard "$memory_guard" '
    .nodeSelector == null and
    [.initContainers[].name] == ["require-policy","stage-config","unwrap-transit"] and
    all(.initContainers[1:][];
        .command == ["/bin/sh","-ec"] and
        (.args[0] | startswith($guard + "\n\ncheck_memory /proc/swaps /proc/self/mounts /stage /run/signer\n")) and
        any(.volumeMounts[]; .name == "runtime" and .mountPath == "/run/signer" and .readOnly)) and
    (.containers[0].command == ["/bin/sh","-ec",
        ($guard + "\n\ncheck_memory /proc/swaps /proc/self/mounts /etc/signer /run/signer\nexec /usr/bin/signer \"$@\"\n"),
        "signer-start"]) and
    (.containers[0].args == ["serve","--config","/etc/signer/server.json","--proxy-tls-dir","/etc/signer/proxy-tls"])
' >/dev/null
for invalid in proxyTLS.existingSecret= transit.enabled=false policy.requireExisting=false \
    proxyTLS.existingSecret=fixture-config proxyTLS.existingSecret=wrapped \
    'config.keys={server.json,ssh.pub,working-subkeys.gpg,extra}'; do
    if helm template fixture charts/signer "${production_values[@]}" --set "$invalid" \
        > "$scratch/production-error" 2>&1; then
        echo "Production accepted $invalid" >&2
        exit 1
    fi
    grep -F 'production requires' "$scratch/production-error"
done
pod_spec "$scratch/transit.yaml" | jq -e '
    .containers[0].command == null and
    all(.initContainers[]; .args[0] | contains("check_memory") | not) and
    .automountServiceAccountToken == false and
    .serviceAccountName == "test-auth" and
    [.initContainers[].name] == ["stage-config","unwrap-transit"] and
    ([.initContainers[], .containers[]] |
      map(select(any(.volumeMounts[]; .name | startswith("transit-"))) | .name) == ["unwrap-transit"]) and
    (.volumes[] | select(.name == "transit-auth") |
      .projected.sources[0].serviceAccountToken == {audience:"test-audience",expirationSeconds:600,path:"token"}) and
    (.volumes[] | select(.name == "config") | .emptyDir.medium == "Memory") and
    (.volumes[] | select(.name == "transit-wrapped") |
      .secret.secretName == "wrapped" and [.secret.items[].key] == ["pepper","worker-passphrase","host"])
' >/dev/null
for invalid in 'config.keys={server.json,pepper}' 'config.keys={server.json,worker-passphrase}' \
    'config.keys={server.json,host}' transit.address=http://example.org transit.key=../other \
    transit.image=example.org/bao:latest transit.wrappedSecret=fixture-config transit.audience=; do
    if helm template fixture charts/signer "${transit_values[@]}" --set-string "$invalid" \
        > "$scratch/transit-error" 2>&1; then
        echo "Unsafe Transit setting accepted: $invalid" >&2
        exit 1
    fi
done

helm template fixture charts/signer "${transit_values[@]}" \
    --set-string proxyTLS.existingSecret=proxy-server > "$scratch/proxy.yaml"
pod_spec "$scratch/proxy.yaml" | jq -e '
    (.containers[0].args[-2:] == ["--proxy-tls-dir","/etc/signer/proxy-tls"]) and
    ([.initContainers[], .containers[]] |
      map(select(any(.volumeMounts[]; .name=="proxy-tls" and .readOnly)) | .name) == ["stage-config"]) and
    (.volumes[] | select(.name=="proxy-tls") |
      .secret.secretName=="proxy-server" and [.secret.items[].key] == ["ca.crt","tls.crt","tls.key"])
' >/dev/null
stage_config=$(yq -er '
    select(.kind == "Deployment") | .spec.template.spec.initContainers[0].args[0]
' "$scratch/proxy.yaml")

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
    docker run "${runtime[@]}" -i --entrypoint /bin/sh "$image" -es -- "$memory_guard" \
        < .github/scripts/test-memory.sh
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
for test_file in tls.crt tls.key ca.crt; do
    printf '%s\n' "$test_file" > "/proxy/$test_file"
done
FIXTURE
        printf '%s\n' "$stage_config"
        cat <<'CHECK'
test "$(stat -c '%a %u' /stage/private)" = '700 10001'
test "$(stat -c '%a %u' /stage/private/server.json)" = '600 10001'
test "$(stat -c '%a %u' /stage/private/worker.bundle)" = '600 10001'
cmp /input/server.json /stage/private/server.json
cmp /input/worker.bundle /stage/private/worker.bundle
for test_file in tls.crt tls.key ca.crt; do
    cmp "/proxy/$test_file" "/stage/private/proxy-tls/$test_file"
    test "$(stat -c '%a %u' "/stage/private/proxy-tls/$test_file")" = '600 10001'
done
CHECK
    } | docker run -i "${runtime[@]}" --tmpfs /input:mode=0777 \
        --tmpfs /proxy:mode=0777 \
        --tmpfs /stage:mode=0777 --entrypoint /bin/sh "$image" -e
    docker run "${runtime[@]}" --tmpfs /policy:mode=0777 \
        --tmpfs /seed:mode=0700,uid=10001,gid=10001 \
        --entrypoint /bin/sh "$image" -ec '
        expect_failure() {
            if /bin/sh -ec "$1" signer-policy "$2"; then
                echo "Unsafe policy bootstrap succeeded" >&2
                exit 1
            fi
        }
        : > /seed/policy.db
        expect_failure "$1" "$2"
        test ! -e /policy/private
        echo seed > /seed/policy.db
        echo original > /policy/policy.db
        expect_failure "$1" "$2"
        test ! -e /policy/private
        rm /policy/policy.db
        /bin/sh -ec "$1" signer-policy "$2"
        db=/policy/private/policy.db
        cmp /seed/policy.db "$db"
        test "$(stat -c %u:%g:%a /policy/private)" = 10001:10001:700
        test "$(stat -c %u:%g:%a "$db")" = 10001:10001:600
        echo live > "$db"
        echo changed > /seed/policy.db
        /bin/sh -ec "$1" signer-policy "$2"
        test "$(cat "$db")" = live
        chmod 0644 "$db"
        expect_failure "$1" "$2"
        rm "$db"
        expect_failure "$1" "$2"
        test ! -e "$db"
    ' signer-policy-test "$seed_policy" "$seed_mode"
    docker run "${runtime[@]}" --tmpfs /policy:mode=0777 \
        --entrypoint /bin/sh "$image" -ec '
        validate_policy() { /bin/sh -ec "$1" signer-policy "$2"; }
        expect_failure() {
            if validate_policy "$@"; then
                echo "Unsafe restored policy was accepted" >&2
                exit 1
            fi
        }
        expect_failure "$@"
        test ! -e /policy/private
        mkdir -m 0700 /policy/private
        db=/policy/private/policy.db
        expect_failure "$@"
        test ! -e "$db"
        umask 077
        : > "$db"
        expect_failure "$@"
        printf "restored\n" > "$db"
        chmod 0644 "$db"
        expect_failure "$@"
        chmod 0600 "$db"
        validate_policy "$@"
        test "$(cat "$db")" = restored
        chmod 0750 /policy/private
        expect_failure "$@"
        chmod 0700 /policy/private
        mv "$db" /policy/private/backup
        ln -s backup "$db"
        expect_failure "$@"
    ' signer-restore-test "$restore_policy" "$restore_mode"
    docker run "${runtime[@]}" --tmpfs /policy:mode=0777 \
        --tmpfs /policy/private:mode=0700,uid=10001,gid=10002 \
        --entrypoint /bin/sh "$image" -ec '
        umask 077
        printf "restored\n" > /policy/private/policy.db
        if /bin/sh -ec "$1" signer-policy "$2"; then
            echo "Restore mode accepted an unexpected policy directory group" >&2
            exit 1
        fi
    ' signer-restore-group-test "$restore_policy" "$restore_mode"
    echo "Verified linux/$arch release binary, runtime, config staging and policy setup"
done
