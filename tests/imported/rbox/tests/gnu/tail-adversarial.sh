#!/usr/bin/env bash
# Hostile names, descriptor states, scale, sparse data, and output errors for tail.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_TAIL:-/opt/gnu/coreutils-9.11/bin/tail}
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-tail-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
odd=$'odd\xffname'
newline=$'line\nbreak'
printf 'first\nsecond\nunterminated' >"$root/$odd"
printf 'a\0b\0c\0tail' >"$root/$newline"
dd if=/dev/zero bs=1048576 count=8 2>/dev/null | tr '\0' x >"$root/large"
printf '\nlast\n' >>"$root/large"
truncate -s 1G "$root/sparse"
printf 'sparse-tail\n' | dd of="$root/sparse" bs=1 seek=$((1024 * 1024 * 1024 - 12)) conv=notrunc 2>/dev/null
for ((index = 0; index < 256; index++)); do printf '%s\n' "$index" >"$root/file-$index"; done
pass=0 fail=0

compare() {
    local name=$1
    shift
    local gs=0 rs=0
    set +e
    timeout 30s "$gnu" "$@" >"$root/g.out" 2>"$root/g.err"; gs=$?
    timeout 30s env _RBOX_TEST_NATIVE_COREUTILS=tail "$rbox" tail "$@" \
        >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tail adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.out" "$root/r.out" | sed -n '1,120p' || :
        diff -u "$root/g.err" "$root/r.err" | sed -n '1,120p' || :
    fi
}

compare_stdin() {
    local name=$1 input=$2
    shift 2
    local gs=0 rs=0
    set +e
    timeout 30s "$gnu" "$@" <"$input" >"$root/g.out" 2>"$root/g.err"; gs=$?
    timeout 30s env _RBOX_TEST_NATIVE_COREUTILS=tail "$rbox" tail "$@" \
        <"$input" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1)); echo "FAIL tail adversarial stdin: $name status=$gs/$rs"
    fi
}

compare 'non-UTF-8 filename and unterminated data' -n2 "$root/$odd"
compare 'newline filename and NUL records' -z -n2 "$root/$newline"
compare 'eight-MiB record crosses every buffer boundary' -n1 "$root/large"
compare 'large byte window remains exact' -c1048577 "$root/large"
compare 'one-GiB sparse seek avoids proportional allocation' -c32 "$root/sparse"
compare_stdin 'forced pipe line ring' "$root/large" ---presume-input-pipe -n257
compare_stdin 'forced pipe byte ring' "$root/large" ---presume-input-pipe -c16385

files=()
for ((index = 0; index < 256; index++)); do files+=("$root/file-$index"); done
compare '256 sequential operands preserve order and close ownership' -q -n1 "${files[@]}"

set +e
"$gnu" -n1 "$root/large" >/dev/full 2>"$root/g.err"; gs=$?
env _RBOX_TEST_NATIVE_COREUTILS=tail "$rbox" tail -n1 "$root/large" \
    >/dev/full 2>"$root/r.err"; rs=$?
set -e
if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo "FAIL tail adversarial: /dev/full status=$gs/$rs"
    diff -u "$root/g.err" "$root/r.err" || :
fi

set +e
timeout 10s "$gnu" -n1 - <&- >"$root/g.out" 2>"$root/g.err"; gs=$?
_RBOX_TEST_NATIVE_COREUTILS=tail timeout 10s "$rbox" tail -n1 - <&- \
    >"$root/r.out" 2>"$root/r.err"; rs=$?
set -e
if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
    && cmp -s "$root/g.err" "$root/r.err"; then
    pass=$((pass + 1))
else
    fail=$((fail + 1)); echo "FAIL tail adversarial: closed stdin status=$gs/$rs"
fi

echo "GNU tail adversarial: $pass pass, $fail fail"
((fail == 0))
