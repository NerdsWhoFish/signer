#!/usr/bin/env bash
set -euo pipefail
umask 077

unset CDPATH
here=$(cd "$(dirname "$0")" && pwd)
unset SSH_AGENT_PID GPG_AGENT_INFO GPG_TTY GIT_SSH GIT_SSH_COMMAND
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE GIT_CONFIG_COUNT GIT_CONFIG_PARAMETERS
export GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
export GIT_AUTHOR_NAME=Fixture GIT_AUTHOR_EMAIL=fixture@example.invalid
export GIT_COMMITTER_NAME=Fixture GIT_COMMITTER_EMAIL=fixture@example.invalid

# Keep paths short enough for Unix sockets and independent of the user's agent.
dir=$(mktemp -d /tmp/signer.XXXXXXXX)
container=
cleanup() {
    if [[ -S "$dir/control" ]]; then
        ssh -F /dev/null -S "$dir/control" -O exit tester@fixture || true
    fi
    if [[ -n "$container" ]]; then
        docker stop -t 1 "$container" >/dev/null || echo "Check container $container" >&2
    fi
    cd /
    find "$dir" -depth -delete
}
trap cleanup EXIT
trap 'exit 1' INT TERM
cd "$dir"
export GNUPGHOME="$dir/client" SSH_AUTH_SOCK="$dir/agent"
mkdir "$GNUPGHOME"
gpg --version | head -n 1

# Download packages before generating any credentials. No host mounts or ports.
image=$(docker build -q - <<'DOCKER'
FROM alpine:3.25
RUN apk add --no-cache gnupg openssh-server git
DOCKER
)
container=$(docker run --rm -d --network none --tmpfs /work:mode=0700 "$image" sleep 600)
docker exec "$container" sh -ec '
    mkdir /run/sshd
    adduser -D -h /work/tester tester
    echo "tester:$(head -c 32 /dev/urandom | base64)" | chpasswd
    chown tester:tester /work
    ssh-keygen -q -t ed25519 -N "" -C host -f /etc/ssh/ssh_host_ed25519_key
    gpg --version | head -n 1
'

# Bootstrap the transport independently of the SSH key being tested.
ssh-keygen -q -t ed25519 -N '' -C transport -f transport
docker exec -i -u tester "$container" sh -ec 'umask 077; cat > /work/tester/authorized_keys' < transport.pub
host_key=$(docker exec "$container" cat /etc/ssh/ssh_host_ed25519_key.pub)
printf 'fixture %s\n' "$host_key" > known_hosts

worker() {
    docker exec -i -u tester "$container" sh -s -- "$1" < "$here/worker.sh"
}
worker prepare
for file in public.gpg identity.pub message.gpg; do
    docker exec "$container" cat "/work/tester/$file" > "$file"
done
gpg --batch --no-autostart --import public.gpg
printf 'signer fixture\n' > message

# Run sshd on stdin/stdout. The only connections come from this Docker client.
proxy="docker exec -i $container /usr/sbin/sshd -i -e -f /dev/null"
proxy+=" -h /etc/ssh/ssh_host_ed25519_key -o AuthenticationMethods=publickey"
proxy+=" -o AllowUsers=tester -o AuthorizedKeysFile=/work/tester/authorized_keys"
proxy+=" -o AllowStreamLocalForwarding=local -o AllowAgentForwarding=no"
opts=(-F /dev/null -o "ProxyCommand=$proxy" -o "UserKnownHostsFile=$dir/known_hosts"
    -o GlobalKnownHostsFile=/dev/null -o StrictHostKeyChecking=yes
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=8)
remote=/work/tester/worker
ssh "${opts[@]}" -i "$dir/transport" -o IdentityAgent=none -o ExitOnForwardFailure=yes \
    -M -S "$dir/control" -fN -L "$SSH_AUTH_SOCK:$remote/S.gpg-agent.ssh" \
    -L "$GNUPGHOME/S.gpg-agent:$remote/S.gpg-agent.extra" tester@fixture
unlink transport

assert_locked() {
    ssh-add -L | cut -d' ' -f1,2 | cmp - <(cut -d' ' -f1,2 identity.pub)
    if ssh-add -T "$dir/identity.pub" 2>/dev/null ||
        gpg --batch --no-autostart --detach-sign -o - message > /dev/null 2>&1 ||
        gpg --batch --no-autostart --decrypt message.gpg > /dev/null 2>&1; then
        echo 'A locked worker accepted a private key operation' >&2
        exit 1
    fi
}

assert_locked
worker unlock
ssh-add -T "$dir/identity.pub"
ssh -n "${opts[@]}" -i "$dir/identity.pub" tester@fixture true
echo 'PASS SSH authentication'

printf 'fixture@example.invalid %s\n' "$(cat identity.pub)" > allowed
git init -q -b main repo
(
    cd repo
    git config gpg.format ssh
    git config user.signingkey "$dir/identity.pub"
    git config gpg.ssh.allowedSignersFile "$dir/allowed"
    git commit -q --allow-empty -S -m 'test: fixture'
    git verify-commit HEAD
    git tag -s v0 -m 'test'
    git verify-tag v0
    printf -v GIT_SSH_COMMAND '%q ' ssh "${opts[@]}" -i "$dir/identity.pub"
    export GIT_SSH_COMMAND
    git push tester@fixture:/work/tester/remote.git main v0
)
echo 'PASS Git SSH commit, tag and push'

gpg --no-autostart --batch --detach-sign message
gpg --no-autostart --batch --verify message.sig message
echo 'PASS OpenPGP signing'
gpg --no-autostart --batch --decrypt message.gpg | cmp message -
echo 'PASS OpenPGP decryption'

worker lock
assert_locked
test -z "$(find "$GNUPGHOME" -name '*.key' -print)"
echo 'PASS locked before unlock and after cache flush'
