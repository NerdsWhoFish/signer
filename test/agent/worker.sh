#!/bin/sh
# Runs as an unprivileged user in the network-isolated test container.
set -eu
set -o pipefail
umask 077
cd /work/tester

export GNUPGHOME=/work/tester/worker
generate() {
    gpg --batch --pinentry-mode loopback --passphrase-fd 3 "$@" 3<unlock
}

prepare() {
    mkdir offline worker
    head -c 32 /dev/urandom | base64 > unlock
    printf '%s\n' allow-preset-passphrase 'pinentry-program /bin/false' > worker/gpg-agent.conf

    (
        export GNUPGHOME=/work/tester/offline
        generate --quick-gen-key 'Signer fixture <fixture@example.invalid>' ed25519 cert 1d
        fpr=$(gpg --with-colons --list-keys | awk -F: '$1=="fpr" && !f {f=$10} END {print f}')
        test -n "$fpr"
        generate --quick-add-key "$fpr" ed25519 sign 1d
        generate --quick-add-key "$fpr" cv25519 encr 1d
        generate --quick-add-key "$fpr" ed25519 auth 1d

        gpg --export "$fpr" > public.gpg
        gpg --export-ssh-key "$fpr" > identity.pub
        printf 'signer fixture\n' | gpg --batch --encrypt -r "$fpr" > message.gpg
        generate --export-secret-subkeys "$fpr" | GNUPGHOME=/work/tester/worker generate --import
        gpgconf --kill all
    )
    find offline -depth -delete
    gpgconf --kill gpg-agent
    gpg --with-colons --with-keygrip --list-secret-keys | awk -F: '
        $1=="sec" && $15=="#" {stub=1}
        $1=="ssb" {usage=$12}
        $1=="grp" && usage {print usage, $10; count++; usage=""}
        END {if (!stub || count!=3) exit 1}
    ' > grips
    auth=$(awk '$1=="a" {print $2}' grips)
    test -n "$auth"
    test "$(gpg-connect-agent "KEYATTR $auth Use-for-ssh: true" /bye)" = OK
    cat identity.pub >> authorized_keys
    git init --quiet --bare --initial-branch=main remote.git
}

unlock_worker() {
    # The agent's extra socket has its own cache. SSH uses the ordinary cache.
    while read -r usage grip; do
        case "$usage" in
            a) /usr/libexec/gpg-preset-passphrase --preset "$grip" < unlock ;;
            s|e) /usr/libexec/gpg-preset-passphrase --restricted --preset "$grip" < unlock ;;
            *) exit 1 ;;
        esac
    done < grips
    unlink unlock
}

case "$1" in
    prepare) prepare ;;
    unlock) unlock_worker ;;
    lock) gpgconf --reload gpg-agent ;;
    *) exit 1 ;;
esac
