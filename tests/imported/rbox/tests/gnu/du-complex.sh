#!/usr/bin/env bash
# GNU Coreutils 9.11 du option, traversal, accounting, and randomized tests.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || {
    echo "du-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
}
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/aarch64-unknown-linux-musl/release/rbox}
iterations=${RBOX_GNU_DU_FUZZ_ITERATIONS:-200}
seed=${RBOX_GNU_FUZZ_SEED:-20260823}
[[ -x $runner && $iterations =~ ^[0-9]+$ && $seed =~ ^[0-9]+$ ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-du.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
fixture=$root/fixture
mkdir -p "$fixture/tree/sub/deep" "$fixture/empty" "$fixture/other"
printf abc >"$fixture/tree/small"
printf 'nested payload\n' >"$fixture/tree/sub/leaf"
printf x >"$fixture/tree/sub/deep/one"
dd if=/dev/zero of="$fixture/tree/sparse" bs=1 count=1 seek=1048575 2>/dev/null
ln "$fixture/tree/small" "$fixture/tree/hard"
ln -s sub "$fixture/tree/link-sub"
ln -s ../tree/small "$fixture/other/link-file"
printf excluded >"$fixture/tree/drop.skip"
printf '*.skip\n*/deep\n' >"$fixture/excludes"
printf 'tree\0empty\0tree/small\0' >"$fixture/names0"
printf 'tree\0\0empty\0' >"$fixture/bad-names0"
printf '%s\0' tree empty tree/small >"$fixture/stdin0"
/opt/gnu/coreutils-9.11/bin/touch -h -d @1700000000.123456789 \
    "$fixture/tree/link-sub" "$fixture/other/link-file"
/opt/gnu/coreutils-9.11/bin/touch -d @1600000000.111111111 \
    "$fixture/tree/small" "$fixture/tree/hard"
/opt/gnu/coreutils-9.11/bin/touch -d @1650000000.222222222 \
    "$fixture/tree/sub/leaf" "$fixture/tree/sub/deep/one" "$fixture/tree/sparse" \
    "$fixture/tree/drop.skip" "$fixture/excludes" "$fixture/names0" \
    "$fixture/bad-names0" "$fixture/stdin0"
/opt/gnu/coreutils-9.11/bin/touch -d @1500000000.333333333 \
    "$fixture/tree/sub/deep" "$fixture/tree/sub" "$fixture/tree" \
    "$fixture/empty" "$fixture/other" "$fixture"

pass=0 fail=0 case_number=0
run_case()
{
    case_number=$((case_number + 1))
    if RBOX_GNU_NATIVE=du RBOX_GNU_FIXTURE="$fixture" \
        RBOX_GNU_STDIN="$fixture/stdin0" RBOX_GNU_SAME_CWD=1 \
        "$runner" du "$@" \
        >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        printf 'FAIL du case=%d argv=' "$case_number"
        printf ' %q' "$@"; printf '\n'; sed -n '1,240p' "$root/result"
        fail=$((fail + 1))
    fi
}
run_full()
{
    local label=$1 gs rs gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/du
    shift
    case_number=$((case_number + 1))
    set +e
    (cd "$fixture" && "$gnu" "$@" . >/dev/full 2>"$root/g.err"); gs=$?
    (cd "$fixture" && _RBOX_TEST_NATIVE_COREUTILS=du "$rbox" du "$@" . \
        >/dev/full 2>"$root/r.err"); rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL du /dev/full $label case=$case_number status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

# Complete GNU option table, aliases, abbreviations, required/optional
# arguments, short clusters, permutation, conflicts, and diagnostics.
run_case --help
run_case --version
run_case --help=x
run_case --version=x
run_case --unknown
run_case -q
run_case -d
run_case -B
run_case -t
run_case -X
run_case --max-depth
run_case --block-size
run_case --threshold
run_case --exclude
run_case --exclude-from
run_case --files0-from
run_case --time-style
run_case --time=x
run_case --time-style=x --time
run_case --block-size=x
run_case --threshold=x
run_case -t SIZE
run_case --threshold=
run_case --threshold=-0
run_case --max-depth=0x1 tree
run_case --max-depth=-1 tree
run_case -d0 --max-depth=-1 --summarize empty
run_case --threshold=9223372036854775808 tree
run_case --threshold=-9223372036854775809 tree
run_case --files0-from=tree
run_case -X tree
run_case -as tree
run_case -s --max-depth=0 tree
run_case -s --max-depth=2 tree
run_case --all --summarize tree
run_case --inodes --apparent-size tree
run_case tree --help
run_case tree --version
run_case tree -a
run_case -- tree --help
run_case --ap tree
run_case --dereference-a tree/link-sub
run_case --human tree
run_case --one tree
run_full default
run_full help --help
run_full version --version
run_case --time-s=iso --time tree

# Traversal, all output modes, scaling, hard links, sparse files, symlinks,
# post-order rows, totals, depth, thresholds, patterns, NUL records, and time.
for args in \
    'tree' '-a tree' '-s tree' '-c tree' '-ac tree' '-0 tree' '-a0 tree' \
    '-h tree' '--si tree' '-b tree' '-A tree' '-k tree' '-m tree' \
    '-B1 tree' '-B512 tree' '-B4K tree' '--block-size=KB tree' \
    '--block-size=MiB tree' '--inodes tree' '--inodes -a tree' \
    '--inodes -h tree' '--inodes --si tree' \
    '-S tree' '-Sa tree' '-d0 tree' '-d1 tree' '-d2 tree' \
    '--max-depth=99 tree' '--threshold=1 tree' '--threshold=8K tree' \
    '--threshold=-8K tree' '--threshold=-1 tree' \
    '--exclude=*.skip tree' '--exclude=*/deep tree' '--exclude=[^/]* tree' '-X excludes tree' \
    '-P tree/link-sub' '-H tree/link-sub' '-D tree/link-sub' '-L tree/link-sub' \
    '-P tree' '-L tree' '-x tree' '-l tree/small tree/hard' \
    'tree/small tree/hard' 'tree/small tree/small' \
    '--time tree' '--time=atime tree/small' '--time=ctime tree/small' \
    '--time --time-style=full-iso tree' '--time --time-style=long-iso tree' \
    '--time --time-style=iso tree' '--time --time-style=+%s tree' \
    '--time --time-style=+%s.%3N tree/sub' \
    '--time --time-style=+%s.%12N tree/sub' \
    '--time --time-style=+%s.%N_%3N_%q_%k_%l_%P_%:z_%::z_%:::z_%^c_%_3d_%+6Y tree/sub' \
    '--time --time-style=+%Y-%m-%d_%H:%M:%S tree' \
    '--files0-from=names0' '--files0-from=bad-names0' \
    '--files0-from=-' '--files0-from=names0 tree' \
    'missing' 'tree missing empty' '' '-'; do
    read -r -a argv <<<"$args"
    run_case "${argv[@]}"
done

# Seeded random repeated/conflicting flag and operand combinations.  Every
# option family participates, including invalid spellings and file inputs.
state=$((seed & 2147483647))
rand_below(){ state=$(((state*1103515245+12345)&2147483647)); REPLY=$((state%$1)); }
options=(-0 -a -A -b -c -D -H -h -k -L -l -m -P -S -s -x -ac -a0 -Sh
    -d0 -d1 -d2 -B1 -B512 -B4K -BKB -t1 -t8K -t-8K -Xexcludes
    --null --all --apparent-size --bytes --total --dereference-args
    --max-depth=0 --max-depth=2 --files0-from=names0 --human-readable
    --inodes --dereference --count-links --no-dereference --separate-dirs
    --si --summarize --threshold=1 --threshold=-8K --time
    --time-style=iso --time-style=full-iso
    '--time-style=+%s' '--exclude=*.skip' --exclude-from=excludes
    --one-file-system --ap --dereference-a --human --one
    --help --version --help=x --version=x --unknown -q --)
operands=(tree tree/sub tree/small tree/hard tree/link-sub empty missing '' -)
for ((iteration=1; iteration<=iterations; iteration++)); do
    argv=()
    rand_below 7; count=$REPLY
    for ((pick=0; pick<count; pick++)); do
        rand_below "${#options[@]}"; argv+=("${options[$REPLY]}")
    done
    rand_below 4; count=$REPLY
    for ((pick=0; pick<count; pick++)); do
        rand_below "${#operands[@]}"; argv+=("${operands[$REPLY]}")
    done
    rand_below 2
    if ((REPLY)); then
        for ((i=${#argv[@]}-1; i>0; i--)); do
            rand_below $((i+1)); j=$REPLY
            value=${argv[$i]}; argv[$i]=${argv[$j]}; argv[$j]=$value
        done
    fi
    run_case "${argv[@]}"
done

echo "GNU du complex: $pass pass, $fail fail, seed=$seed, fuzz=$iterations"
((fail == 0))
