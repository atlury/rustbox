#!/usr/bin/env bash
# Adversarial GNU Coreutils 9.11 touch state and boundary comparisons.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
gnu_touch=${RBOX_GNU_TOUCH:-/opt/gnu/coreutils-9.11/bin/touch}
[[ -x $rbox && -x $gnu_touch ]] || exit 2

root=$(mktemp -d /tmp/rbox-touch-adversarial.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir "$root/base" "$root/gnu" "$root/rbox" "$root/gnu-bin"
ln -s "$gnu_touch" "$root/gnu-bin/touch"
printf 'ordinary\n' >"$root/base/file"
printf 'second\n' >"$root/base/second"
printf 'reference\n' >"$root/base/ref"
mkdir "$root/base/dir"
ln -s file "$root/base/link"
ln -s nowhere "$root/base/dangling"
"$gnu_touch" -t 200102030405.06 "$root/base/ref"
"$gnu_touch" -t 201112131415.16 "$root/base/file" "$root/base/second"
"$gnu_touch" -h -t 200908070605.04 "$root/base/link" "$root/base/dangling"

pass=0 fail=0 case_number=0
snapshot()
{
    local directory=$1 entry
    (
        cd "$directory"
        for entry in file second ref dir link dangling missing created 0101000070; do
            if [[ -e $entry || -L $entry ]]; then
                if [[ -L $entry ]]; then
                    # Formatting %N reads a symlink and updates its atime on
                    # Linux, so compare link type, size and mtime only.
                    /opt/gnu/coreutils-9.11/bin/stat \
                        --printf='%n|%f|%s|%y\n' -- "$entry"
                else
                    /opt/gnu/coreutils-9.11/bin/stat \
                        --printf='%n|%f|%s|%x|%y\n' -- "$entry"
                fi
            fi
        done
    )
}

run_case()
{
    case_number=$((case_number + 1))
    /opt/gnu/coreutils-9.11/bin/rm -rf "$root/gnu" "$root/rbox"
    mkdir "$root/gnu" "$root/rbox"
    /opt/gnu/coreutils-9.11/bin/cp -a "$root/base/." "$root/gnu/"
    /opt/gnu/coreutils-9.11/bin/cp -a "$root/base/." "$root/rbox/"
    for directory in "$root/gnu" "$root/rbox"; do
        "$gnu_touch" -t 201112131415.16 \
            "$directory/file" "$directory/second" "$directory/dir"
        "$gnu_touch" -t 200102030405.06 "$directory/ref"
        "$gnu_touch" -h -t 200908070605.04 \
            "$directory/link" "$directory/dangling"
    done
    set +e
    (cd "$root/gnu" && env PATH="$root/gnu-bin:/usr/bin:/bin" touch "$@") \
        >"$root/gnu.out" 2>"$root/gnu.err"
    gnu_status=$?
    (cd "$root/rbox" && env _RBOX_TEST_NATIVE_COREUTILS=touch \
        "$rbox" touch "$@") >"$root/rbox.out" 2>"$root/rbox.err"
    rbox_status=$?
    set -e
    snapshot "$root/gnu" >"$root/gnu.state"
    snapshot "$root/rbox" >"$root/rbox.state"
    if [[ $gnu_status == "$rbox_status" ]] \
        && cmp -s "$root/gnu.out" "$root/rbox.out" \
        && cmp -s "$root/gnu.err" "$root/rbox.err" \
        && cmp -s "$root/gnu.state" "$root/rbox.state"; then
        pass=$((pass + 1))
    else
        fail=$((fail + 1))
        printf 'FAIL touch adversarial case=%d GNU=%d Rbox=%d argv=' \
            "$case_number" "$gnu_status" "$rbox_status"
        printf ' %q' "$@"
        printf '\n'
        diff -u "$root/gnu.out" "$root/rbox.out" | sed -n '1,120p' || true
        diff -u "$root/gnu.err" "$root/rbox.err" | sed -n '1,120p' || true
        diff -u "$root/gnu.state" "$root/rbox.state" | sed -n '1,200p' || true
    fi
}

run_case -t 202002290102.03 file
run_case -a -t 202002290102.03 file
run_case -m -t 202002290102.03 file
run_case -am -t 202002290102.60 file
run_case -r ref file
run_case -a -r ref file
run_case -m -r ref file
run_case -r ref -d second file
run_case -r ref -d 'second ago' file
run_case -r ref -d month file
run_case -r ref -d '1.000000001 seconds' file
run_case -h -r link dangling
run_case -h -d '2009-10-10 12:34:56.123456789 UTC' link
run_case -h -c missing
run_case -c -t 202002290102.03 missing
run_case -t 202002290102.03 created
run_case --time=access -d @1234567890.123456789 file
run_case --time=modify -d @1234567890.123456789 file
run_case --no-dereference --reference=link file
run_case -r ref -d second file second
run_case -d 0102030405.06 file
run_case -d 20200230 file
run_case -d 202002300000 file
run_case -t 202002300000 file
run_case -t 202001010000.61 file
run_case -t 202001010000 -r ref file
run_case --time= file
run_case --no file
run_case -- -c

cluster=-
for ((index=0; index<4096; index++)); do cluster+=a; done
run_case "$cluster" -t 202002290102.03 file

long_name=
for ((index=0; index<4096; index++)); do long_name+=x; done
run_case -t 202002290102.03 "$long_name"

many=()
for ((index=0; index<256; index++)); do many+=("created-$index"); done
run_case -c -t 202002290102.03 "${many[@]}"

# Obsolete MMDDhhmmYY grammar is gated by both the version and operand count.
export _POSIX2_VERSION=199209 POSIXLY_CORRECT=1
run_case 0101000070 file
unset _POSIX2_VERSION POSIXLY_CORRECT

printf 'touch adversarial: %d pass, %d fail\n' "$pass" "$fail"
((fail == 0))
