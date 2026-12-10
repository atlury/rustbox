#!/usr/bin/env bash
# Hostile descriptors, separators, names, output failures, and scale for tac.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/tac-focused/release/rbox}
gnu=${RBOX_GNU_TAC:-/opt/gnu/coreutils-9.11/bin/tac}
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-tac-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
odd=$'odd\xffname'
newline=$'line\nbreak'
printf 'first\nsecond\n' >"$root/$odd"
printf 'left::middle:::right::' >"$root/$newline"
dd if=/dev/zero bs=1048576 count=1 2>/dev/null | tr '\0' x >"$root/large"
printf '\nend\n' >>"$root/large"
for ((index = 0; index < 256; index++)); do printf '%s\n' "$index" >"$root/file-$index"; done
pass=0 fail=0

compare() {
    local name=$1
    shift
    local gs=0 rs=0
    set +e
    timeout 30s "$gnu" "$@" >"$root/g.out" 2>"$root/g.err"; gs=$?
    timeout 30s env _RBOX_TEST_NATIVE_COREUTILS=tac "$rbox" tac "$@" \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tac adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/g.out" "$root/r.out" | sed -n '1,120p' || :
        diff -u "$root/g.err" "$root/r.err" | sed -n '1,120p' || :
    fi
}

compare_pipe() {
    local name=$1 tmpdir=$2 input=$3
    shift 3
    local gs=0 rs=0
    set +e
    printf '%s' "$input" | timeout 30s env TMPDIR="$tmpdir" "$gnu" "$@" \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    printf '%s' "$input" | timeout 30s env TMPDIR="$tmpdir" \
        _RBOX_TEST_NATIVE_COREUTILS=tac "$rbox" tac "$@" \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tac adversarial pipe: %s status=%d/%d\n' "$name" "$gs" "$rs"
        diff -u "$root/g.out" "$root/r.out" | sed -n '1,120p' || :
        diff -u "$root/g.err" "$root/r.err" | sed -n '1,120p' || :
    fi
}

compare 'non-UTF-8 filename and contents remain byte exact' "$root/$odd"
compare 'overlapping literal separator at a newline-containing path' -s :: "$root/$newline"
compare 'one MiB record crosses every internal buffer boundary' "$root/large"
compare 'regex alternation and anchors retain GNU Emacs syntax' -br -s $'.\\|\n' "$root/$odd"
compare 'one MiB regex no-match scan remains linear' -r -s not-there "$root/large"
compare 'dense greedy regex avoids repeated prefix scans' -r -s 'x+' "$root/large"

files=()
for ((index = 0; index < 256; index++)); do files+=("$root/file-$index"); done
compare '256 sequential operands close every named descriptor' "${files[@]}"

compare_pipe 'nonexistent TMPDIR falls back to /tmp' "$root/no/such" $'a\nb\n' - -
compare_pipe 'one reusable temp stream handles repeated stdin operands' "$root" $'a\nb\n' -s '' - - -

set +e
timeout 10s "$gnu" - - <&- >"$root/g.out" 2>"$root/g.err"; gs=$?
_RBOX_TEST_NATIVE_COREUTILS=tac timeout 10s "$rbox" tac - - <&- \
    >"$root/r.out" 2>"$root/r.err"; rs=$?
set -e
if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" && cmp -s "$root/g.err" "$root/r.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo "FAIL tac adversarial: closed stdin status=$gs/$rs"
fi

set +e
"$gnu" "$root/large" >/dev/full 2>"$root/g.err"; gs=$?
env _RBOX_TEST_NATIVE_COREUTILS=tac "$rbox" tac "$root/large" >/dev/full 2>"$root/r.err"; rs=$?
set -e
if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo "FAIL tac adversarial: /dev/full status=$gs/$rs"
    diff -u "$root/g.err" "$root/r.err" || :
fi

echo "GNU tac adversarial: $pass pass, $fail fail"
((fail == 0))
