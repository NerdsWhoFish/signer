#!/bin/sh
check_memory() {
    if ! awk '
        NR == 1 && NF == 5 && $1 == "Filename" && $2 == "Type" &&
            $3 == "Size" && $4 == "Used" && $5 == "Priority" { header = 1 }
        END { if (!header || NR != 1) exit 1 }
    ' "$1"; then
        echo '{"operation":"memory.check","result":"error","reason":"swap_active_or_unknown"}' >&2
        exit 1
    fi

    for target in "$3" "$4"; do
        if ! awk -v target="$target" '
            $2 == target {
                seen++
                if (NF == 6 && $3 == "tmpfs" && $4 ~ /(^|,)noswap(,|$)/) protected++
            }
            END { if (seen != 1 || protected != 1) exit 1 }
        ' "$2"; then
            echo '{"operation":"memory.check","result":"error","reason":"mount_unprotected_or_unknown"}' >&2
            exit 1
        fi
    done
    echo '{"operation":"memory.check","result":"ok"}' >&2
}
