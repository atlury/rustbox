#!/bin/sh
# Linux test guest only. Arguments are absolute paths, including the test directory.
set -eu
export PATH=/usr/bin:/bin LC_ALL=C
work=$(mktemp -d)
# diff_directories changes to an unprivileged uid before dispatch.
chmod 755 "$work"
trap 'rm -rf "$work"' EXIT
export RBOX_PATH="$work/dispatch"
cp "$1/dispatch.sh" "$RBOX_PATH"
chmod +x "$RBOX_PATH"
failed=0
for STAGE in "$2" "$3"; do
    ln -s "$STAGE" "$work/bin"
    echo "BEGIN $STAGE"
    python3 "$1/behavior.py" "$STAGE" || failed=1
    if [ ! -x "$STAGE/getconf" ]; then echo 'MISSING getconf'; fi
    python3 "$1/tty.py" "$1/posix" --test-threads=1 || failed=1
    python3 "$1/contracts.py" "$STAGE" || failed=1
    for suite in obligations publication writes; do
        python3 "$1/$suite.py" "$STAGE" || failed=1
    done
    python3 "$1/oracles.py" "$STAGE" "$1/jobs.json" || failed=1
    for name in compression_aliases cut_utf8_stream diff_directories linux_dd_streams \
                linux_findmnt_tree linux_lscpu_masks linux_lscpu_tables linux_mktemp; do
        rc=0
        timeout -k 1 20 python3 "$1/$name.py" "$RBOX_PATH" || rc=$?
        echo "SCRIPT $name $rc"
        if [ "$rc" -ne 0 ]; then failed=1; fi
    done
    unlink "$work/bin"
    echo "END $STAGE"
done
exit "$failed"
