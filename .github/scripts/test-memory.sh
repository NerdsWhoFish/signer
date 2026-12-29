#!/bin/sh
set -eu

cd /run/signer
guard="$1
check_memory swaps mounts /stage /run/signer"
header='Filename Type Size Used Priority'
stage='tmpfs /stage tmpfs ro,noswap,relatime 0 0'
runtime='tmpfs /run/signer tmpfs rw,size=65536k,noswap 0 0'

reject() {
    if /bin/sh -ec "$guard" 2>diagnostic; then
        echo "Memory guard accepted $1" >&2
        exit 1
    fi
    grep -Fq "\"reason\":\"$2\"" diagnostic
}

printf '%s\n' "$stage" "$runtime" > mounts
reject missing-swaps swap_active_or_unknown
: > swaps
reject empty-swaps swap_active_or_unknown
echo 'unknown header' > swaps
reject malformed-header swap_active_or_unknown
printf '%s\n' "$header" '/dev/zram0 partition 1024 0 10' > swaps
reject unused-swap-device swap_active_or_unknown
echo "$header" > swaps
/bin/sh -ec "$guard"

rm mounts
reject missing-mounts mount_unprotected_or_unknown
for invalid in '' "$runtime" 'tmpfs /stage tmpfs rw 0 0' \
    'tmpfs /stage tmpfs rw,noswapfake 0 0' '/dev/disk /stage ext4 rw,noswap 0 0'; do
    printf '%s\n' "$invalid" "$runtime" > mounts
    reject invalid-stage mount_unprotected_or_unknown
done
printf '%s\n' "$stage" "$runtime" "$runtime" > mounts
reject ambiguous-runtime mount_unprotected_or_unknown
printf '%s\n' "$stage" 'tmpfs /run/signer tmpfs rw,relatime 0 0' > mounts
reject swappable-runtime mount_unprotected_or_unknown
