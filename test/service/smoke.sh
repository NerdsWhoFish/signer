#!/bin/sh
set -eu
set -o pipefail
umask 077

cd /work
export LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null
offline=/work/offline
export GNUPGHOME=/work/client
server=127.0.0.1:40717
session_seconds=12
server_pid=
client_pid=
device_pid=
second_pid=

stop() {
    kill -CONT "$1" 2>/dev/null || true
    kill -TERM "$1"
    wait "$1"
}

cleanup() {
    status=$?
    trap - EXIT
    for pid in "$client_pid" "$second_pid" "$server_pid" "$device_pid"; do
        if [ -n "$pid" ]; then
            stop "$pid" || true
        fi
    done
    if [ "$status" != 0 ]; then
        if [ -f prompts ]; then
            printf 'PIN prompts seen: %s\n' "$(wc -l < prompts)" >&2
        fi
        for log in server.log client.log device.log; do
            if [ -f "$log" ]; then
                printf '%s\n' "$log" >&2
                cat "$log" >&2
            fi
        done
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

wait_for() {
    tries=60
    until "$@"; do
        tries=$((tries - 1))
        if [ "$tries" -eq 0 ]; then
            printf 'Fixture did not become ready: %s\n' "$*" >&2
            return 1
        fi
        sleep 0.15
    done
}

generate() {
    gpg --no-options --batch --homedir "$offline" --pinentry-mode loopback \
        --passphrase-fd 3 "$@" 3<passphrase
}

key_field() {
    awk -v role="$1" -v col="$2" '$1 == role {print $col}' key-roles
}

mkdir "$offline" "$GNUPGHOME" runtime
gpg --version | awk 'NR == 1'
head -c 32 /dev/urandom | base64 > passphrase
head -c 32 /dev/urandom > pepper
generate --quick-gen-key 'Fixture <fixture@example.invalid>' ed25519 cert 1d
primary=$(gpg --no-options --homedir "$offline" --with-colons --list-keys | awk -F: '$1 == "fpr" && !fpr {fpr=$10} END {print fpr}')
generate --quick-add-key "$primary" ed25519 sign 1d
generate --quick-add-key "$primary" cv25519 encr 1d
generate --quick-add-key "$primary" ed25519 auth 1d
gpg --no-options --homedir "$offline" --with-colons --with-keygrip --list-secret-keys |
    awk -F: '
        $1 == "ssb" { usage=$12 }
        $1 == "fpr" { fingerprint=$10 }
        $1 == "grp" && usage { print usage, fingerprint, $10; usage="" }
    ' > key-roles
authentication=$(key_field a 2)
signing=$(key_field s 2)
encryption=$(key_field e 2)
test -n "$authentication"
test -n "$signing"
test -n "$encryption"

gpg --no-options --homedir "$offline" --export "$primary" > public.gpg
gpg --no-options --homedir "$offline" --export-ssh-key "$authentication!" > identity.pub
generate --export-secret-subkeys "$authentication!" "$signing!" "$encryption!" > subkeys.gpg
printf 'fixture message encrypted before Signer startup\n' > message
gpg --no-options --batch --homedir "$offline" --encrypt --recipient "$encryption!" < message > message.gpg
gpgconf --homedir "$offline" --kill all
rm -rf "$offline"

ssh-keygen -q -t ed25519 -N '' -f /work/host
ssh-keygen -q -t ed25519 -N '' -f /work/device
ssh-keygen -q -t ed25519 -N '' -f /work/second
device_fingerprint=$(ssh-keygen -lf device.pub | awk '{print $2}')
second_fingerprint=$(ssh-keygen -lf second.pub | awk '{print $2}')

expect <<'EXPECT'
set timeout 10
log_user 0
spawn signer admin --db /work/policy.db --pepper-file /work/pepper set-pin fixture
expect { -exact "New PIN: " {} timeout {exit 1} eof {exit 1} }
send -- "123456\r"
expect { -exact "Confirm PIN: " {} timeout {exit 1} eof {exit 1} }
send -- "123456\r"
expect { eof {} timeout {exit 1} }
set status [wait]
if {[llength $status] != 4 || [lindex $status 2] != 0 || [lindex $status 3] != 0} {
    exit 1
}
EXPECT
signer admin --db /work/policy.db --pepper-file /work/pepper approve fixture /work/device.pub
signer admin --db /work/policy.db --pepper-file /work/pepper approve fixture /work/second.pub
cp policy.db before-revocation.db

cat > server.json <<CONFIG
{
  "listen": "$server",
  "revoke_socket": "/work/revoke.sock",
  "lifetime": "${session_seconds}s",
  "policy_file": "/work/policy.db",
  "pepper_file": "/work/pepper",
  "host_key_file": "/work/host",
  "runtime_dir": "/work/runtime",
  "bundle_file": "/work/subkeys.gpg",
  "passphrase_file": "/work/passphrase",
  "ssh_public_key_file": "/work/identity.pub",
  "primary_fingerprint": "$primary",
  "authentication": {"fingerprint": "$authentication", "keygrip": "$(key_field a 3)"},
  "signing": {"fingerprint": "$signing", "keygrip": "$(key_field s 3)"},
  "encryption": {"fingerprint": "$encryption", "keygrip": "$(key_field e 3)"},
  "devices": [
    {"user": "fixture", "fingerprint": "$second_fingerprint", "ssh": true},
    {"user": "fixture", "fingerprint": "$device_fingerprint", "ssh": true, "sign": true, "decrypt": true}
  ]
}
CONFIG

cat > /work/pinentry <<'PINENTRY'
#!/bin/sh
printf 'OK fixture pinentry\n'
while IFS= read -r request; do
    case "$request" in
        SETDESC\ *|SETPROMPT\ *) printf 'OK\n' ;;
        GETPIN)
            printf 'prompt\n' >> /work/prompts
            printf 'D 123456\nOK\n'
            ;;
        BYE) printf 'OK\n'; exit 0 ;;
        *) exit 1 ;;
    esac
done
PINENTRY
chmod 700 /work/pinentry
: > prompts

gpg --no-options --batch --no-autostart --import public.gpg
pgp_socket=$(gpgconf --list-dirs agent-socket)

signer serve --config /work/server.json >server.log 2>&1 &
server_pid=$!
server_ready() {
    ssh-keyscan -T 1 -t ed25519 -p "${server##*:}" "${server%:*}" >/dev/null 2>&1
}
wait_for server_ready

ssh-agent -D -a /work/device.sock >device.log 2>&1 &
device_pid=$!
wait_for test -S /work/device.sock
SSH_AUTH_SOCK=/work/device.sock ssh-add /work/device /work/second
rm /work/device /work/second

start_client() {
    signer client --server "$server" --user fixture --host-key /work/host.pub \
        --device-key /work/device.pub --device-agent /work/device.sock \
        --pinentry /work/pinentry --ssh-socket /work/ssh.sock --pgp-socket "$pgp_socket" >client.log 2>&1 &
    client_pid=$!
    wait_for test -S /work/ssh.sock
    wait_for test -S "$pgp_socket"
}

list_identity() {
    ssh-add -L | cut -d ' ' -f 1,2 | cmp - identity.blob
}

cut -d ' ' -f 1,2 identity.pub > identity.blob
export SSH_AUTH_SOCK=/work/ssh.sock
start_client
list_identity
echo 'PASS SSH identity discovery'

git init --quiet --initial-branch=main repo
git -C repo -c user.name=Fixture -c user.email=fixture@example.invalid \
    -c gpg.format=ssh -c user.signingKey=/work/identity.pub commit --allow-empty -S -m 'signed fixture'
printf 'fixture@example.invalid %s\n' "$(cat identity.pub)" > allowed-signers
git -C repo -c gpg.format=ssh -c gpg.ssh.allowedSignersFile=/work/allowed-signers verify-commit HEAD
echo 'PASS Git SSH signing'

gpg --no-options --batch --no-autostart --local-user "$signing!" --detach-sign -o message.sig message
gpg --no-options --batch --no-autostart --status-fd 1 --verify message.sig message |
    awk -v fingerprint="$signing" '$2 == "VALIDSIG" && $3 == fingerprint {found=1} END {exit !found}'
gpg --no-options --batch --no-autostart --decrypt message.gpg | cmp - message
test -z "$(find "$GNUPGHOME" -name '*.key' -print)"
test "$(wc -l < prompts)" -eq 1
grep -q '"operation":"worker.openpgp.policy","outcome":"probe"' server.log
if grep -Eq '"operation":"worker\.(openpgp|ssh)\.policy","outcome":"failure"' server.log; then
    echo 'A supported client operation triggered a policy error' >&2
    exit 1
fi
echo 'PASS OpenPGP signing and decryption on the shared unlock'

kill -STOP "$client_pid"
wait_for grep -q '^State:.*T (stopped)' "/proc/$client_pid/status"
sleep "$((session_seconds + 1))"
kill -CONT "$client_pid"
list_identity &
list_pid=$!
gpg --no-options --batch --no-autostart --decrypt message.gpg | cmp - message
wait "$list_pid"
test "$(wc -l < prompts)" -eq 2
echo 'PASS one shared PIN prompt after client suspension across expiry'

stop "$client_pid"
client_pid=
test ! -e /work/ssh.sock
test ! -e "$pgp_socket"
test -S /work/device.sock
start_client
list_identity
test "$(wc -l < prompts)" -eq 3
kill -KILL "$client_pid"
wait "$client_pid" || true
client_pid=
test -S /work/ssh.sock
start_client
wait_for grep -q 'agent listeners ready' client.log
list_identity
test "$(wc -l < prompts)" -eq 3
echo 'PASS client recovery after abrupt exit'

signer client --server "$server" --user fixture --host-key /work/host.pub \
    --device-key /work/second.pub --device-agent /work/device.sock \
    --pinentry /work/pinentry --ssh-socket /work/second.sock >second.log 2>&1 &
second_pid=$!
wait_for test -S /work/second.sock
SSH_AUTH_SOCK=/work/second.sock list_identity
test "$(wc -l < prompts)" -eq 4
signer revoke --socket /work/revoke.sock fixture "$second_fingerprint"
if signer revoke --socket /work/revoke.sock fixture "$second_fingerprint" 2>duplicate.log; then
    echo 'Duplicate revocation was acknowledged' >&2
    exit 1
fi
grep -q 'revocation unconfirmed' duplicate.log
grep -q '"operation":"admin.revoke","outcome":"success"' server.log
grep -q '"operation":"admin.revoke","outcome":"failure"' server.log
if grep -qF -e "$second_fingerprint" -e fixture server.log duplicate.log; then
    echo 'Device identity leaked in diagnostics' >&2
    exit 1
fi
refuse_second() {
    if SSH_AUTH_SOCK=/work/second.sock ssh-add -L >/dev/null 2>&1; then
        echo 'Revoked device still had access' >&2
        exit 1
    fi
    kill -0 "$second_pid"
}
refuse_second
refuse_second
list_identity
test "$(wc -l < prompts)" -eq 4
echo 'PASS live selective revocation and refusal before PIN'
stop "$client_pid"
client_pid=
test ! -e /work/ssh.sock
test ! -e "$pgp_socket"

stop "$server_pid"
server_pid=
test -z "$(ls -A /work/runtime)"
echo 'PASS explicit lock and socket cleanup'

if signer serve --config /work/server.json >revoked.log 2>&1; then
    echo 'Revoked device accepted through stale config' >&2
    exit 1
fi
grep -q 'unknown, duplicate or empty device binding' revoked.log
test -z "$(ls -A /work/runtime)"
echo 'PASS live revocation persists and blocks startup with a stale binding'

# The backup predates revocation. Both restored inputs must agree.
cp before-revocation.db policy.db
signer admin --db /work/policy.db --pepper-file /work/pepper revoke fixture "$second_fingerprint"
grep -vF "$second_fingerprint" server.json > restored.json
signer serve --config /work/restored.json >restored.log 2>&1 &
server_pid=$!
wait_for server_ready
refuse_second
test "$(wc -l < prompts)" -eq 4
start_client
list_identity
gpg --no-options --batch --no-autostart --decrypt message.gpg | cmp - message
test "$(wc -l < prompts)" -eq 5
echo 'PASS restored policy requires fresh PIN and decrypts existing ciphertext after reconciliation'
