#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 unexpand comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/unexpand
[[ -x $rbox && -x $gnu && -c /dev/full ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-unexpand-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin" "$root/fixture"
ln -s "$gnu" "$root/gnu-bin/unexpand"
pass=0 fail=0 cases=0

printf '        x\n' >"$root/default"
printf 'a       b\n' >"$root/internal"
printf 'a\0      b\n' >"$root/nul"
printf '\342\200\203       x\n' >"$root/utf8"
printf '\360\200A\377      x\n' >"$root/invalid"
printf '\342\200' >"$root/incomplete"
printf '\342' >"$root/fixture/first"
printf '\200\243       x\n' >"$root/fixture/second"
printf '1234   ' >"$root/fixture/part-a"
printf ' x\n' >"$root/fixture/part-b"
printf '        operand\n' >"$root/fixture/operand"
printf '        late\n' >"$root/fixture/-a"
mkdir "$root/fixture/dir"
dd if=/dev/zero bs=1048576 count=1 status=none | tr '\0' ' ' >"$root/large"
printf 'x\n' >>"$root/large"

compare()
{
    local label=$1 mode=$2 locale=$3 input=$4
    shift 4
    cases=$((cases + 1))
    local gs=0 rs=0
    local posix_env=()
    [[ ${case_posix:-0} == 1 ]] && posix_env=(POSIXLY_CORRECT=1)
    case $mode in
        normal)
            (cd "$root/fixture" && env -i HOME=/tmp PATH="$root/gnu-bin:/usr/bin:/bin" \
                LC_ALL="$locale" TZ=UTC0 "${posix_env[@]}" unexpand "$@" <"$input") \
                >"$root/go" 2>"$root/ge" || gs=$?
            (cd "$root/fixture" && env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL="$locale" \
                TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=unexpand "${posix_env[@]}" \
                "$rbox" unexpand "$@" <"$input") >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        stdin-closed)
            (cd "$root/fixture"; exec 0<&-; env -i HOME=/tmp \
                PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL="$locale" TZ=UTC0 \
                "${posix_env[@]}" unexpand "$@") >"$root/go" 2>"$root/ge" || gs=$?
            (cd "$root/fixture"; exec 0<&-; env -i HOME=/tmp PATH=/usr/bin:/bin \
                LC_ALL="$locale" TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=unexpand \
                "${posix_env[@]}" "$rbox" unexpand "$@") \
                >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        full)
            (cd "$root/fixture" && env -i HOME=/tmp PATH="$root/gnu-bin:/usr/bin:/bin" \
                LC_ALL="$locale" TZ=UTC0 "${posix_env[@]}" unexpand "$@" <"$input" \
                >/dev/full) 2>"$root/ge" || gs=$?
            (cd "$root/fixture" && env -i HOME=/tmp PATH=/usr/bin:/bin LC_ALL="$locale" \
                TZ=UTC0 _RBOX_TEST_NATIVE_COREUTILS=unexpand "${posix_env[@]}" \
                "$rbox" unexpand "$@" <"$input" >/dev/full) 2>"$root/re" || rs=$?
            : >"$root/go"; : >"$root/ro"
            ;;
    esac
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" \
        && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL unexpand adversarial case=%d label=%s GNU=%d Rbox=%d argv=' \
            "$cases" "$label" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
    fi
    unset case_posix
}

compare default normal C "$root/default"
compare internal-all normal C "$root/internal" -a
compare nul-width normal C "$root/nul" -a
compare utf8-separator normal C.UTF-8 "$root/utf8" -a
compare invalid-utf8-locale normal rbox-missing.UTF-8 "$root/utf8" -a
compare invalid-utf8 normal C.UTF-8 "$root/invalid" -a
compare incomplete-utf8 normal C.UTF-8 "$root/incomplete" -a
compare file-boundary-encoding normal C.UTF-8 /dev/null -a first second
compare file-boundary-state normal C /dev/null -a part-a part-b
compare missing-between normal C /dev/null -a part-a missing part-b
compare repeated-stdin normal C "$root/default" -a - -
compare explicit-plus normal C "$root/internal" -t 3,+6
compare legacy-stops normal C "$root/internal" -a -3,9
case_posix=1 compare posix-late-option normal C /dev/null operand -a
compare closed-stdin stdin-closed C /dev/null -a
compare closed-stdin-named stdin-closed C /dev/null -a operand
compare directory normal C /dev/null -a dir
compare full-output full C "$root/default" -a
compare full-help full C /dev/null --help
compare full-version full C /dev/null --version
compare large-stream normal C "$root/large" -a

long_cluster=-$(printf '%4096s' '' | tr ' ' a)
compare long-cluster normal C /dev/null "$long_cluster"
compare allocation-bound normal C /dev/null -t 9223372036854775807

printf 'GNU unexpand adversarial: %d/%d pass, %d fail\n' "$pass" "$cases" "$fail"
((fail == 0))
