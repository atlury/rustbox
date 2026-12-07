#!/usr/bin/env bash
# GNU Coreutils 9.11 tty parser, descriptor, PTY, and seeded argv differentials.
# Copyright (C) 1990-2026 Free Software Foundation, Inc.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
runner=${RBOX_GNU_RUNNER:-$repo_root/scripts/test-gnu-coreutils.sh}
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/tty
iterations=${RBOX_GNU_TTY_FUZZ_ITERATIONS:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260905}
[[ -f /etc/apk/repositories ]] || export RBOX_GNU_ALLOW_HOST=1
root=$(mktemp -d /tmp/rbox-gnu-tty.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
pass=0 fail=0 cases=0

run_case()
{
    local posix=$1
    shift
    cases=$((cases + 1))
    if RBOX_GNU_POSIXLY_CORRECT=$posix "$runner" tty "$@" >"$root/result" 2>&1; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tty case=%d posix=%d argv=' "$cases" "$posix"
        printf ' %q' "$@"; printf '\n'; sed -n '1,120p' "$root/result"
    fi
}

run_case 0
run_case 0 -s
run_case 0 -ss
run_case 0 -sss
run_case 0 --silent
run_case 0 --silen
run_case 0 --s
run_case 0 --quiet
run_case 0 --qu
run_case 0 --q
run_case 0 --help
run_case 0 --h
run_case 0 --version
run_case 0 --v
run_case 0 --help=x
run_case 0 --h=x
run_case 0 --version=x
run_case 0 --v=x
run_case 0 --silent=x
run_case 0 --s=x
run_case 0 --quiet=x
run_case 0 --q=x
run_case 0 --unknown
run_case 0 -sx
run_case 0 -xs
run_case 0 -
run_case 0 ''
run_case 0 extra
run_case 0 extra --help
run_case 0 -- extra --help
run_case 1 extra --help
run_case 1 extra --silent
run_case 1 -s extra --help

# Normal, help, and version output all use the pinned exit-failure value 3.
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/tty"
for argument in normal --help --version; do
    argv=(); [[ $argument == normal ]] || argv+=("$argument")
    set +e
    env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C tty "${argv[@]}" \
        </dev/null >/dev/full 2>"$root/g.err"; gs=$?
    env -i LC_ALL=C "$rbox" tty "${argv[@]}" \
        </dev/null >/dev/full 2>"$root/r.err"; rs=$?
    set -e
    cases=$((cases + 1))
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL tty /dev/full=$argument status=$gs/$rs"
        diff -u "$root/g.err" "$root/r.err" || true
    fi
done

# Give both implementations a fresh controlling pseudoterminal on stdin.
pty_helper=${RBOX_GNU_TTY_PTY:-}
if [[ -x $pty_helper ]]; then
    pty=$pty_helper
elif command -v rustc >/dev/null 2>&1 && [[ -e /dev/ptmx ]]; then
    rustc --edition=2024 -C opt-level=2 -o "$root/pty" "$repo_root/tests/gnu/nohup-pty.rs" -l util
    pty=$root/pty
else
    pty=
fi
if [[ -n $pty && -e /dev/ptmx ]]; then
    mkdir "$root/work" "$root/gpty" "$root/rpty"
    set +e
    "$pty" i "$root/work" "$root/gpty" -1 022 "$gnu"; gh=$?
    "$pty" i "$root/work" "$root/rpty" -1 022 "$rbox" tty; rh=$?
    set -e
    cases=$((cases + 1))
    if [[ $gh == 0 && $rh == 0 ]] && diff -r "$root/gpty" "$root/rpty" >/dev/null; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL tty PTY harness=$gh/$rh"
        diff -r "$root/gpty" "$root/rpty" || true
    fi
else
    fail=$((fail + 1)); cases=$((cases + 1)); echo 'FAIL tty PTY prerequisites missing'
fi

state=$((seed & 2147483647))
rand_below() { state=$(((state * 1103515245 + 12345) & 2147483647)); REPLY=$((state % $1)); }
pool=(-s -ss -sss -sx -xs --silent --silen --s --silent=x --quiet --qu --q
    --quiet=x --help --version --help=x --version=x --unknown -x -xy -- - '' extra)
for ((round = 0; round < iterations; round++)); do
    argv=(); rand_below 8; count=$REPLY
    for ((index = 0; index < count; index++)); do
        rand_below "${#pool[@]}"; argv+=("${pool[$REPLY]}")
    done
    rand_below 2; run_case "$REPLY" "${argv[@]}"
done

printf 'tty complex/fuzz: %d/%d passed (seed=%d, random=%d)\n' \
    "$pass" "$cases" "$seed" "$iterations"
((fail == 0))
