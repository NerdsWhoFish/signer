#!/bin/sh
set -eu
umask 077
state=/policy/private
mode=$1
test "$mode" = seed || test "$mode" = require-existing

# Never let a switch from the original claim layout silently reset approvals.
test ! -e /policy/policy.db
test ! -L /policy/policy.db
if [ "$mode" = seed ] && [ ! -e "$state" ] && [ ! -L "$state" ]; then
    test -s /seed/policy.db
    stage=$(mktemp -d /policy/.bootstrap.XXXXXX)
    trap 'rm -rf "$stage"' EXIT
    install -m 0600 /seed/policy.db "$stage/policy.db"
    sync -f "$stage"
    mv -T "$stage" "$state"
    sync -f /policy
fi

# Reseeding damaged state would undo revocations.
test -d "$state"
test ! -L "$state"
test "$(stat -c '%u:%g:%a' "$state")" = 10001:10001:700
test -f "$state/policy.db"
test ! -L "$state/policy.db"
test -s "$state/policy.db"
test "$(stat -c '%u:%g:%a' "$state/policy.db")" = 10001:10001:600
