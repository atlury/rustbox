#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 uniq comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/uniq
[[ -x $rbox && -x $gnu && -c /dev/full ]] || exit 2

root=$(mktemp -d /tmp/rbox-gnu-uniq-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/gnu-bin" "$root/fixture"
ln -s "$gnu" "$root/gnu-bin/uniq"
pass=0 fail=0 cases=0

printf 'a\na\nb\nc\nc\nc\nd\n' >"$root/groups"
printf 'a\0a\0b\0b\0last' >"$root/nul"
printf 'a \343\200\200same\nb\t\343\200\200same\nc x different\n' >"$root/utf8-fields"
printf '\303\244x\n\303\244x\n\303\266x\n' >"$root/utf8-chars"
printf '\377x\n\377x\n\200x\n' >"$root/invalid"
printf 'unterminated\nunterminated' >"$root/eof"
printf 'named\nnamed\ninput\n' >"$root/fixture/operand"
dd if=/dev/zero bs=1048576 count=4 status=none | tr '\0' x >"$root/long-line"
printf '\n' >>"$root/long-line"
for ((index=0; index<50000; index++)); do printf 'same\n'; done >"$root/large-group"

compare()
{
    local label=$1 mode=$2 locale=$3 input=$4
    shift 4
    cases=$((cases + 1))
    local gs=0 rs=0
    local -a environment=(HOME=/tmp LC_ALL="$locale" TZ=UTC0)
    [[ ${case_posix:-0} == 1 ]] && environment+=(POSIXLY_CORRECT=1)
    [[ ${case_posix2+x} == x ]] && environment+=("_POSIX2_VERSION=$case_posix2")
    case $mode in
        normal)
            (cd "$root/fixture" && env -i PATH="$root/gnu-bin:/usr/bin:/bin" \
                "${environment[@]}" uniq "$@" <"$input") \
                >"$root/go" 2>"$root/ge" || gs=$?
            (cd "$root/fixture" && env -i PATH=/usr/bin:/bin "${environment[@]}" \
                _RBOX_TEST_NATIVE_COREUTILS=uniq "$rbox" uniq "$@" <"$input") \
                >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        stdin-closed)
            (cd "$root/fixture"; exec 0<&-; env -i PATH="$root/gnu-bin:/usr/bin:/bin" \
                "${environment[@]}" uniq "$@") >"$root/go" 2>"$root/ge" || gs=$?
            (cd "$root/fixture"; exec 0<&-; env -i PATH=/usr/bin:/bin \
                "${environment[@]}" _RBOX_TEST_NATIVE_COREUTILS=uniq \
                "$rbox" uniq "$@") >"$root/ro" 2>"$root/re" || rs=$?
            ;;
        full)
            (cd "$root/fixture" && env -i PATH="$root/gnu-bin:/usr/bin:/bin" \
                "${environment[@]}" uniq "$@" <"$input" >/dev/full) \
                2>"$root/ge" || gs=$?
            (cd "$root/fixture" && env -i PATH=/usr/bin:/bin "${environment[@]}" \
                _RBOX_TEST_NATIVE_COREUTILS=uniq "$rbox" uniq "$@" <"$input" \
                >/dev/full) 2>"$root/re" || rs=$?
            : >"$root/go"; : >"$root/ro"
            ;;
    esac
    if [[ $gs == "$rs" ]] && cmp -s "$root/go" "$root/ro" \
        && cmp -s "$root/ge" "$root/re"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL uniq adversarial case=%d label=%s GNU=%d Rbox=%d argv=' \
            "$cases" "$label" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/go" "$root/ro" || true
        diff -u "$root/ge" "$root/re" || true
    fi
    unset case_posix case_posix2
}

compare default normal C "$root/groups"
compare count normal C "$root/groups" -c
compare selected normal C "$root/groups" -du
compare all-prepend normal C "$root/groups" --all-repeated=prepend
compare all-separate normal C "$root/groups" --all-repeated=separate
compare group-prepend normal C "$root/groups" --group=prepend
compare group-append normal C "$root/groups" --group=append
compare group-separate normal C "$root/groups" --group=separate
compare group-both normal C "$root/groups" --group=both
compare nul-groups normal C "$root/nul" -z --group=both
compare utf8-fields normal C.UTF-8 "$root/utf8-fields" -f1
compare utf8-chars normal C.UTF-8 "$root/utf8-chars" -s1
compare invalid-utf8 normal C.UTF-8 "$root/invalid" -s1
compare invalid-locale normal rbox-missing.UTF-8 "$root/utf8-fields" -f1
compare utf8-argmatch-diagnostic normal C.UTF-8 /dev/null --group=bad
compare c-high-bytes normal C "$root/invalid" -i
compare unterminated normal C "$root/eof" -c
compare long-record normal C "$root/long-line" -c
compare large-group normal C "$root/large-group" -c
compare closed-stdin stdin-closed C /dev/null
compare closed-stdin-named stdin-closed C /dev/null operand
compare full-output full C "$root/groups" --group=both
compare full-help full C /dev/null --help
compare group-count-conflict normal C /dev/null --group -c
compare all-count-conflict normal C /dev/null -Dc
case_posix2=200112 compare strict-posix2-plus normal C "$root/groups" +1
case_posix2=200809 compare modern-posix2-plus normal C "$root/groups" +1
case_posix2=garbage compare invalid-posix2-plus normal C "$root/groups" +1
case_posix=1 compare posix-stops-at-file normal C /dev/null missing -d

long_cluster=-$(printf '%4096s' '' | tr ' ' i)
compare long-cluster normal C "$root/groups" "$long_cluster"
compare saturated-field-count normal C "$root/groups" -f 999999999999999999999999999999999

printf 'GNU uniq adversarial: %d/%d pass, %d fail\n' "$pass" "$cases" "$fail"
((fail == 0))
