#!/usr/bin/env bash
# Resource, hostile-name, broken-pipe, and large-stream checks for GNU tee.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu=${RBOX_GNU_TEE:-/opt/gnu/coreutils-9.11/bin/tee}
[[ -x $rbox && -x $gnu ]] || exit 2
root=$(mktemp -d /tmp/rbox-tee-adversarial.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
printf 'alpha\0beta\nlast line without delimiter' >"$root/input"
dd if=/dev/zero bs=1048576 count=8 status=none >"$root/large"
pass=0 fail=0 serial=0

compare_tree() {
    local name=$1 input=$2
    shift 2
    serial=$((serial + 1))
    local gdir="$root/g-$serial" rdir="$root/r-$serial"
    mkdir -p "$gdir/dir" "$rdir/dir"
    printf 'old\0contents\n' >"$gdir/existing"
    printf 'old\0contents\n' >"$rdir/existing"
    local gs=0 rs=0
    set +e
    (cd "$gdir" && timeout 30s "$gnu" "$@") <"$input" \
        >"$root/g.out" 2>"$root/g.err"; gs=$?
    (cd "$rdir" && timeout 30s env _RBOX_TEST_NATIVE_COREUTILS=tee \
        "$rbox" tee "$@") <"$input" >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err" \
        && diff -r --no-dereference "$gdir" "$rdir" >/dev/null; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tee adversarial: %s status=%d/%d argv=' "$name" "$gs" "$rs"
        printf ' %q' "$@"; printf '\n'
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
        diff -r --no-dereference "$gdir" "$rdir" || :
    fi
}

compare_no_stdin() {
    local name=$1
    shift
    local gs=0 rs=0
    set +e
    timeout 30s "$gnu" "$@" <&- >"$root/g.out" 2>"$root/g.err"; gs=$?
    _RBOX_TEST_NATIVE_COREUTILS=tee timeout 30s "$rbox" tee "$@" \
        <&- >"$root/r.out" 2>"$root/r.err"; rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tee adversarial: %s status=%d/%d\n' "$name" "$gs" "$rs"
        diff -u "$root/g.out" "$root/r.out" || :
        diff -u "$root/g.err" "$root/r.err" || :
    fi
}

compare_broken_continue() {
    serial=$((serial + 1))
    local gdir="$root/g-$serial" rdir="$root/r-$serial" gs=0 rs=0
    mkdir "$gdir" "$rdir"
    set +e
    (cd "$gdir"; "$gnu" -p saved <"$root/large" 2>"$root/g.err" \
        | head -c 1 >"$root/g.out"; exit "${PIPESTATUS[0]}"); gs=$?
    (cd "$rdir"; env _RBOX_TEST_NATIVE_COREUTILS=tee "$rbox" tee -p saved \
        <"$root/large" 2>"$root/r.err" | head -c 1 >"$root/r.out"; \
        exit "${PIPESTATUS[0]}"); rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.out" "$root/r.out" \
        && cmp -s "$root/g.err" "$root/r.err" \
        && cmp -s "$gdir/saved" "$rdir/saved" \
        && cmp -s "$root/large" "$rdir/saved"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tee adversarial: broken consumer continuation status=%d/%d\n' "$gs" "$rs"
        diff -u "$root/g.err" "$root/r.err" || :
        stat -c '%n %s' "$gdir/saved" "$rdir/saved" 2>/dev/null || :
    fi
}

compare_nonblocking() {
    if python3 "$script_dir/tee-nonblocking.py" "$gnu" "$rbox" "$root/large"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        echo 'FAIL tee adversarial: nonblocking EAGAIN/poll/retry state'
    fi
}

compare_closed_stdout() {
    serial=$((serial + 1))
    local gdir="$root/g-$serial" rdir="$root/r-$serial" gs=0 rs=0
    mkdir "$gdir" "$rdir"
    set +e
    (cd "$gdir" && "$gnu" saved <"$root/input" >&- 2>"$root/g.err"); gs=$?
    (cd "$rdir" && _RBOX_TEST_NATIVE_COREUTILS=tee "$rbox" tee saved \
        <"$root/input" >&- 2>"$root/r.err"); rs=$?
    set -e
    if [[ $gs == "$rs" ]] && cmp -s "$root/g.err" "$root/r.err" \
        && cmp -s "$gdir/saved" "$rdir/saved"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL tee adversarial: closed stdout descriptor reuse status=%d/%d\n' "$gs" "$rs"
        diff -u "$root/g.err" "$root/r.err" || :
        od -An -tx1c "$gdir/saved" "$rdir/saved" 2>/dev/null || :
    fi
}

compare_tree 'binary input and multiple outputs' "$root/input" out-a out-b
compare_tree 'append preserves existing bytes' "$root/input" -a existing
compare_tree 'dash is a literal filename, unlike smaller donors' "$root/input" -- -
compare_tree 'non-UTF-8 output name' "$root/input" $'odd\xffname'
compare_tree 'newline output name' "$root/input" $'line\nbreak'
compare_tree 'eight-MiB stream and output-error state' "$root/large" -p out-a out-b
compare_tree 'default non-pipe output failure continues' "$root/input" /dev/full out
compare_tree 'warn output failure continues' "$root/input" --output-error=warn /dev/full out
compare_tree 'exit output failure stops immediately' "$root/input" --output-error=exit /dev/full out
compare_tree 'exit-nopipe non-pipe failure stops' "$root/input" --output-error=exit-nopipe /dev/full out

many=()
for ((index = 0; index < 256; index++)); do many+=("file-$index"); done
compare_tree '256 owned outputs close without descriptor leaks' /dev/null "${many[@]}"

compare_no_stdin 'closed standard input diagnostic'
compare_closed_stdout
compare_broken_continue
compare_nonblocking

echo "GNU tee adversarial: $pass pass, $fail fail"
((fail == 0))
