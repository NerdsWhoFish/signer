#!/usr/bin/env bash
set -euo pipefail
dir=$PWD
opts=("$@")
if ssh-add -T "$dir/identity.pub" 2>/dev/null; then
    echo 'Signer accepted an arbitrary signing challenge' >&2
    exit 1
fi
ssh -n "${opts[@]}" -i "$dir/identity.pub" tester@fixture true
echo 'PASS SSH authentication through Signer'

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
echo 'PASS Git SSH commit, tag and push through Signer'
