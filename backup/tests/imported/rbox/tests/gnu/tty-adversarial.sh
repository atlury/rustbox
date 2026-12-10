#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 tty comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/tty
[[ -x $rbox && -x $gnu && -c /dev/full ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-tty-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin"
ln -s "$gnu" "$root/gnu-bin/tty"
pass=0 fail=0 cases=0

compare()
{
    local label=$1 mode=$2
    shift 2
    cases=$((cases + 1))
    local gs=0 rs=0
    local posix_env=()
    [[ ${POSIXLY_CORRECT:-} == 1 ]] && posix_env=(POSIXLY_CORRECT=1)
    case $mode in
        normal)
            env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C "${posix_env[@]}" tty "$@" \
                </dev/null >"$root/go" 2>"$root/ge" || gs=$?
            env -i LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=tty "${posix_env[@]}" "$rbox" tty "$@" \
                </dev/null >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        pipe)
            printf input | env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C tty "$@" \
                >"$root/go" 2>"$root/ge" || gs=$?
            printf input | env -i LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=tty "$rbox" tty "$@" \
                >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        stdin-closed)
            (exec 0<&-; env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C tty "$@") \
                >"$root/go" 2>"$root/ge" || gs=$?
            (exec 0<&-; env -i LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=tty "$rbox" tty "$@") \
                >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        stdout-closed)
            (exec 1>&-; env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C tty "$@") \
                2>"$root/ge" || gs=$?
            (exec 1>&-; env -i LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=tty "$rbox" tty "$@") \
                2>"$root/re" || rs=$?
            : >"$root/go"; : >"$root/ro"
            ;;
        full)
            env -i PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C tty "$@" \
                </dev/null >/dev/full 2>"$root/ge" || gs=$?
            env -i LC_ALL=C _RBOX_TEST_NATIVE_COREUTILS=tty "$rbox" tty "$@" \
                </dev/null >/dev/full 2>"$root/re" || rs=$?
            : >"$root/go"; : >"$root/ro"
            ;;
    esac
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" \
        && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tty adversarial case=%d label=%s mode=%s GNU=%d Rbox=%d argv=' \
            "$cases" "$label" "$mode" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
    fi
}

compare nonterminal normal
compare nonterminal-silent normal -s
compare pipe pipe
compare pipe-silent pipe --quiet
compare stdin-closed stdin-closed
compare stdin-closed-silent stdin-closed -s
compare stdout-closed stdout-closed
compare stdout-closed-help stdout-closed --help
compare full full
compare full-help full --help
compare full-version full --version

long_cluster=-$(printf '%4096s' '' | tr ' ' s)
compare long-short-cluster normal "$long_cluster"
long_operand=$(printf '%4096s' '' | tr ' ' x)
compare long-operand normal "$long_operand" --help
compare permutation normal "$long_operand" -s --version
POSIXLY_CORRECT=1 compare posix-stop normal "$long_operand" --help

rustc --edition=2024 -C opt-level=2 -o "$root/pty" "$repo_root/tests/gnu/nohup-pty.rs" -l util
mkdir "$root/work" "$root/gpty" "$root/rpty"
"$root/pty" i "$root/work" "$root/gpty" -1 022 "$gnu"
"$root/pty" i "$root/work" "$root/rpty" -1 022 "$rbox" tty
cases=$((cases + 1))
if diff -r "$root/gpty" "$root/rpty" >/dev/null; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo 'FAIL tty adversarial PTY normal'
    diff -r "$root/gpty" "$root/rpty" || true
fi

printf 'GNU tty adversarial: %d/%d pass, %d fail\n' "$pass" "$cases" "$fail"
((fail == 0))
