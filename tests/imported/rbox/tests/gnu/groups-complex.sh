#!/usr/bin/env bash
# GNU Coreutils 9.11 groups parser, account, group-list, and argv suite.
# Copyright (C) 1989-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0 PATH=/tools:/tools/bin:/usr/bin:/bin
[[ -f /etc/apk/repositories ]] || { echo "groups-complex: chroot required" >&2; exit 2; }
runner=${RBOX_GNU_RUNNER:-/src/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
gnu=$prefix/bin/groups
iterations=${RBOX_GNU_GROUPS_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260903}
root=$(mktemp -d /tmp/rbox-gnu-groups.XXXXXX)
"$prefix/bin/cp" -a /etc/passwd "$root/passwd.saved"
"$prefix/bin/cp" -a /etc/group "$root/group.saved"
cleanup() {
    "$prefix/bin/cp" -a "$root/passwd.saved" /etc/passwd
    "$prefix/bin/cp" -a "$root/group.saved" /etc/group
    /tools/rm -rf "$root"
}
trap cleanup EXIT HUP INT TERM
"$prefix/bin/printf" '%s\n' \
    'root:x:0:0:root:/root:/bin/bash' \
    'user:x:1000:1000:user:/home/user:/bin/bash' \
    'alice:x:2000:2000:Alice:/home/alice:/bin/bash' \
    'alias:x:2000:2999:Alias:/home/alias:/bin/bash' \
    'short:x:2100:2100' > /etc/passwd
"$prefix/bin/printf" '%s\n' \
    'root:x:0:' 'user:x:1000:' 'primary:x:2000:alice' \
    'alpha:x:2001:alice' 'beta:x:2002:alice' \
    'duplicate:x:2001:alice' 'aliasprimary:x:2999:' \
    'shortgroup:x:2100' 'broken-record' \
    'overflow:x:4294967296:alice' > /etc/group
pass=0 fail=0 cases=0
run_case() {
    local posix=$1; shift; cases=$((cases + 1))
    if RBOX_GNU_POSIXLY_CORRECT=$posix "$runner" groups "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); printf 'FAIL groups case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; echo; sed -n '1,140p' "$root/result"
    fi
}

run_case 0
run_case 0 root
run_case 0 alice
run_case 0 alias
run_case 0 short
run_case 0 alice root missing
run_case 0 nobody
run_case 0 root nobody
run_case 0 missing
run_case 0 root missing nobody
run_case 0 :1 :2 :3
run_case 0 ''
run_case 0 -
run_case 0 -- root
run_case 0 root --
run_case 0 root -- nobody
run_case 0 -- --help
run_case 0 root --help
run_case 0 root --version
run_case 0 --help
run_case 0 --h
run_case 0 --he
run_case 0 --version
run_case 0 --v
run_case 0 --help=x
run_case 0 --h=x
run_case 0 --version=x
run_case 0 --v=x
run_case 0 --unknown
run_case 0 ---help
run_case 0 -x
run_case 0 -xy
run_case 0 $'a\nb'
run_case 0 $'a\tb'
run_case 0 "a'b"
run_case 0 'a\b'
run_case 0 $'\xff'
printf -v large_username '%65536s' ''
large_username=${large_username// /x}
run_case 0 "$large_username"
many_users=()
for ((index=0; index<1024; index++)); do many_users+=(root); done
run_case 0 "${many_users[@]}"
run_case 1 root --help
run_case 1 root --version
run_case 1 root --
run_case 1 -- root
run_case 1 --help root

# Mandatory state assertion: named getgrouplist ordering preserves the
# repeated non-adjacent group ID, while print_group resolves both as alpha.
cases=$((cases + 1))
"$prefix/bin/printf" 'alice : primary alpha beta alpha\n' >"$root/expected"
set +e
LC_ALL=C "$gnu" alice >"$root/g.state" 2>"$root/g.state.err"; gs=$?
LC_ALL=C "$rbox" groups alice >"$root/r.state" 2>"$root/r.state.err"; rs=$?
set -e
if [[ $gs == 0 && $rs == 0 ]] \
    && cmp -s "$root/expected" "$root/g.state" \
    && cmp -s "$root/expected" "$root/r.state" \
    && cmp -s "$root/g.state.err" "$root/r.state.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo 'FAIL groups mandatory named-group state assertion'
    diff -u "$root/expected" "$root/g.state" || true
    diff -u "$root/expected" "$root/r.state" || true
fi

# Duplicate UIDs are observable because groups.c resolves the operand by name,
# then group-list.c deliberately repeats a getpwuid lookup for mgetgroups.
cases=$((cases + 1))
"$prefix/bin/printf" 'alias : aliasprimary primary\n' >"$root/expected"
set +e
LC_ALL=C "$gnu" alias >"$root/g.state" 2>"$root/g.state.err"; gs=$?
LC_ALL=C "$rbox" groups alias >"$root/r.state" 2>"$root/r.state.err"; rs=$?
set -e
if [[ $gs == 0 && $rs == 0 ]] \
    && cmp -s "$root/expected" "$root/g.state" \
    && cmp -s "$root/expected" "$root/r.state" \
    && cmp -s "$root/g.state.err" "$root/r.state.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo 'FAIL groups duplicate-UID getpwuid state assertion'
    diff -u "$root/expected" "$root/g.state" || true
    diff -u "$root/expected" "$root/r.state" || true
    diff -u "$root/g.state.err" "$root/r.state.err" || true
fi

mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/groups"
for argument in current root --help --version; do
    argv=(); [[ $argument == current ]] || argv+=("$argument")
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C groups "${argv[@]}" \
        >/dev/full 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" groups "${argv[@]}" \
        >/dev/full 2>"$root/r.err"; rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL groups /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

for argument in current root --help --version; do
    argv=(); [[ $argument == current ]] || argv+=("$argument")
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C groups "${argv[@]}" \
        1>&- 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" groups "${argv[@]}" \
        1>&- 2>"$root/r.err"; rs=$?
    set -e; cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL groups closed-stdout=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(--help --h --he --version --v --help=x --version=x --unknown ---help
    -x -xy -- - '' root alice nobody missing :1 :2 :3 '--help' 'a b'
    $'a\nb' $'a\tb' "a'b" 'a\b')
for ((round = 0; round < iterations; round++)); do
    argv=(); rand_below 8; count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done
printf 'groups complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
