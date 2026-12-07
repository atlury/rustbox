#!/bin/sh
# PTY-, descriptor-, metadata-, and argument-aware GNU nohup differential suite.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -u

if [ "${RBOX_GNU_ALLOW_HOST:-0}" != 1 ] && [ ! -f /etc/apk/repositories ]; then
    echo "nohup-complex: refusing to run outside the apk.static chroot" >&2
    exit 2
fi

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
gnu=${RBOX_GNU_NOHUP:-${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}/bin/nohup}
source_dir=${RBOX_GNU_SOURCE:-/root/rbox}
iterations=${RBOX_GNU_FUZZ_CASES:-1000}
seed=${RBOX_GNU_FUZZ_SEED:-20260822}
[ -c /dev/ptmx ] || {
    echo "nohup-complex: the disposable chroot must expose devpts and /dev/ptmx" >&2
    exit 2
}
root=$(mktemp -d /tmp/rbox-gnu-nohup.XXXXXX) || exit 2
trap 'rm -rf "$root"' EXIT HUP INT TERM
chmod 755 "$root"
cp "$rbox" "$root/rbox" || exit 2
chmod 755 "$root/rbox"
rbox=$root/rbox

if [ -n "${RBOX_GNU_NOHUP_PTY:-}" ]; then
    cp "$RBOX_GNU_NOHUP_PTY" "$root/nohup-pty" || exit 2
elif command -v rustc >/dev/null 2>&1; then
    rustc --edition=2024 -C opt-level=2 -o "$root/nohup-pty" "$source_dir/tests/gnu/nohup-pty.rs" -l util || exit 2
else
    echo "nohup-complex: provide RBOX_GNU_NOHUP_PTY or install rustc in the disposable chroot" >&2
    exit 2
fi
chmod 755 "$root/nohup-pty"
full_device=$root/full
if [ "${RBOX_GNU_ALLOW_HOST:-0}" = 1 ] && [ -w /dev/full ]; then
    full_device=/dev/full
else
    mknod "$full_device" c 1 7 || exit 2
    chmod 666 "$full_device"
fi
mkdir "$root/home"
chmod 777 "$root/home"
mkdir "$root/gnu-bin"
cp "$gnu" "$root/gnu-nohup" || exit 2
chmod 755 "$root/gnu-nohup"
ln -s "$root/gnu-nohup" "$root/gnu-bin/nohup"

pass=0
fail=0
case_number=0

snapshot_output()
{
    side=$1 result=$2 work=$3
    for location in work home; do
        if [ "$location" = work ]; then path=$work/nohup.out; else path=$root/home/nohup.out; fi
        if [ -e "$path" ]; then
            cp "$path" "$result/$location.out"
            stat -c '%f %a %s' "$path" >"$result/$location.meta"
        else
            : >"$result/$location.absent"
        fi
    done
}

run_one()
{
    side=$1 mode=$2 uid=$3 mask=$4 work=$5 result=$6
    shift 6
    rm -f "$root/home/nohup.out"
    if [ "${seed_output:-0}" = 1 ]; then printf 'seed-line\n' >"$root/home/nohup.out"; chmod 640 "$root/home/nohup.out"; fi
    if [ "$side" = gnu ]; then
        command=nohup
        native=
    else
        command=$rbox
        native=_RBOX_TEST_NATIVE_COREUTILS=nohup
    fi
    case ${home_environment:-normal} in
        normal) home_assignment="HOME=$root/home" ;;
        slashes) home_assignment="HOME=$root/home///" ;;
        empty) home_assignment='HOME=' ;;
        unset) home_assignment= ;;
        root) home_assignment='HOME=/' ;;
        root_slashes) home_assignment='HOME=////' ;;
        *) exit 2 ;;
    esac
    (
        umask "$mask"
        NOHUP_TEST_FULL="$full_device" "$root/nohup-pty" "$mode" "$work" "$result" "$uid" "$mask" \
            /usr/bin/env -i ${home_assignment:+"$home_assignment"} \
            PATH="$root/gnu-bin:/usr/bin:/bin" LC_ALL=C TZ=UTC0 \
            ${native:+"$native"} ${posix_mode:+POSIXLY_CORRECT=1} \
            "$command" ${native:+nohup} "$@"
    ) || return 2
    snapshot_output "$side" "$result" "$work"
}

compare_case()
{
    mode=$1 uid=$2 mask=$3 work_mode=$4 home_mode=$5
    shift 5
    case_number=$((case_number + 1))
    gr=$root/result.gnu rr=$root/result.rbox gw=$root/work.gnu rw=$root/work.rbox
    rm -rf "$gr" "$rr" "$gw" "$rw"
    mkdir "$gr" "$rr" "$gw" "$rw"
    chmod "$work_mode" "$gw" "$rw"
    chmod "$home_mode" "$root/home"
    run_one gnu "$mode" "$uid" "$mask" "$gw" "$gr" "$@" || exit 2
    run_one rbox "$mode" "$uid" "$mask" "$rw" "$rr" "$@" || exit 2
    chmod 777 "$root/home" "$gw" "$rw"

    if diff -r "$gr" "$rr" >/dev/null; then
        pass=$((pass + 1))
    else
        echo "FAIL nohup case=$case_number mode=$mode uid=$uid umask=$mask argv=$(printf ' %s' "$@")"
        diff -r "$gr" "$rr" || true
        fail=$((fail + 1))
    fi
}

# Every stdin/stdout/stderr terminal combination, with complex child arguments.
for descriptors in n i o e io ie oe ioe; do
    compare_case "$descriptors" -1 022 755 777 /bin/sh -c \
        'printf "out=<%s>|<%s>|<%s>\n" "$1" "$2" "$3"; printf "err=<%s>\n" "$4" >&2; exit 17' \
        child 'two words' '--literal' "quote'and\\slash" newline
done

# The complete standard-options-only surface, including getopt_long's
# canonical-name diagnostics for abbreviated options with arguments.
compare_case n -1 022 755 777 --h
compare_case n -1 022 755 777 --he
compare_case n -1 022 755 777 --v
compare_case n -1 022 755 777 --ver
compare_case n -1 022 755 777 --help=x
compare_case n -1 022 755 777 --he=x
compare_case n -1 022 755 777 --version=x
compare_case n -1 022 755 777 --ver=x
compare_case n -1 022 755 777 -h
compare_case n -1 022 755 777 -v
compare_case n -1 022 755 777 --
compare_case n -1 022 755 777 -- /bin/echo -n --literal-command-argument
compare_case n -1 022 755 777 /bin/echo -n --help
compare_case n -1 022 755 777 -

# Unreadable terminal stdin, inherited ignored SIGHUP, and child status.
compare_case i -1 022 755 777 /bin/sh -c 'IFS= read -r value; printf "read=%s status=%d\n" "$value" "$?"'
compare_case ioe -1 022 755 777 /bin/sh -c 'kill -HUP $$; printf survived; exit 43'

# Failed exec diagnostics must return to the original terminal stderr.
compare_case ioe -1 022 755 777 no-such-nohup-command 'arg with spaces' --literal
compare_case ce -1 022 755 777 no-such-nohup-command
missing_apostrophe="no'such-nohup-command"
missing_backslash='no\such-nohup-command'
missing_newline=$(printf 'no\nsuch-nohup-command')
missing_byte=$(printf 'no\200such-nohup-command')
compare_case n -1 022 755 777 "$missing_apostrophe"
compare_case n -1 022 755 777 "$missing_backslash"
compare_case n -1 022 755 777 "$missing_newline"
compare_case n -1 022 755 777 "$missing_byte"

# Closed stdout plus terminal stderr opens nohup.out solely for stderr.
compare_case ce -1 022 755 777 /bin/sh -c 'printf only-stderr >&2; exit 29'

# Creation ignores the inherited umask, append preserves existing metadata.
compare_case o -1 777 755 777 /bin/sh -c 'printf created'
seed_output=1
compare_case o -1 077 755 777 /bin/sh -c 'printf appended'
seed_output=0

# As an unprivileged uid, fall back from cwd/nohup.out to the shared HOME.
compare_case o 65534 022 555 777 /bin/sh -c 'printf home-fallback'
home_environment=slashes
compare_case o 65534 022 555 777 /bin/sh -c 'printf normalized-home-fallback'
home_environment=empty
compare_case o 65534 022 555 777 /bin/sh -c 'printf must-not-run'
home_environment=unset
compare_case o 65534 022 555 777 /bin/sh -c 'printf must-not-run'
home_environment=root
compare_case o 65534 022 555 777 /bin/sh -c 'printf must-not-run'
home_environment=root_slashes
compare_case o 65534 022 555 777 /bin/sh -c 'printf must-not-run'
home_environment=normal

# If both output locations fail, POSIXLY_CORRECT changes 125 to 127.
compare_case o 65534 022 555 555 /bin/sh -c 'printf must-not-run'
posix_mode=1
compare_case o 65534 022 555 555 /bin/sh -c 'printf must-not-run'
posix_mode=

# A failed advisory write is fatal even though nohup.out was opened.
compare_case of -1 022 755 777 /bin/sh -c 'printf must-not-run'

# close_stdout converts help/version stdout failures and post-exec stderr
# failures to nohup's configured internal-failure status.
compare_case u -1 022 755 777 --help
compare_case u -1 022 755 777 --version
compare_case uf -1 022 755 777 --help
compare_case f -1 022 755 777 no-such-nohup-output-command
compare_case f -1 022 755 777 /tmp
posix_mode=1
compare_case u -1 022 755 777 --help
compare_case f -1 022 755 777 /tmp
posix_mode=

# Seeded grammar fuzz: options, `--`, child argv, exit values, and descriptor sets.
state=$seed
random()
{
    state=$(((state * 1103515245 + 12345) & 2147483647))
    random_value=$state
}
i=0
while [ "$i" -lt "$iterations" ]; do
    random; pick=$((random_value % 8))
    case $pick in 0) descriptors=n;; 1) descriptors=i;; 2) descriptors=o;; 3) descriptors=e;; 4) descriptors=io;; 5) descriptors=ie;; 6) descriptors=oe;; *) descriptors=ioe;; esac
    random; exit_value=$((random_value % 64))
    random; option_pick=$((random_value % 7))
    case $option_pick in
        0) compare_case "$descriptors" -1 022 755 777 /bin/sh -c 'printf "%s|%s" "$1" "$2"; exit "$3"' child "arg $i" "--dash=$i" "$exit_value" ;;
        1) compare_case "$descriptors" -1 022 755 777 -- /bin/sh -c 'printf "%s" "$1"; exit "$2"' child "space $i" "$exit_value" ;;
        2) compare_case "$descriptors" -1 022 755 777 --help ;;
        3) compare_case "$descriptors" -1 022 755 777 --version ;;
        4) compare_case "$descriptors" -1 022 755 777 --bad-$i ;;
        5) compare_case "$descriptors" -1 022 755 777 no-such-command-$i "arg $i" ;;
        *) compare_case "$descriptors" -1 022 755 777 /bin/sh -c 'kill -HUP $$; printf ok; exit "$1"' child "$exit_value" ;;
    esac
    i=$((i + 1))
done

echo "GNU nohup complex: $pass pass, $fail fail (seed=$seed fuzz=$iterations)"
[ "$fail" -eq 0 ]
