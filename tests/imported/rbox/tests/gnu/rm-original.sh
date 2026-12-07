#!/usr/bin/env bash
# Run GNU Coreutils 9.11's safe original rm regression directory against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

rbox=${RBOX_GNU_RBOX:-/root/rbox/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
run_as=${RBOX_GNU_RUN_AS:-}
[[ -x $rbox && -f $source_root/tests/rm/rm1.sh ]] || exit 2
[[ -z $run_as ]] || id "$run_as" >/dev/null 2>&1 || exit 2

work=$(mktemp -d /tmp/rbox-rm-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir "$work/src"
cp "$rbox" "$work/src/rm"
# The release-prefix oracle does not install Coreutils' test-only getlimits
# helper.  Supply the C-locale limits needed by this rm test directory so the
# original tests retain their upstream assertions rather than being skipped.
printf '%s\n' '#!/bin/sh' \
    "printf '%s\\n' \"INT_MAX=2147483647\" \"EACCES='Permission denied'\" \"EEXIST='File exists'\" \"ENOTEMPTY='Directory not empty'\" \"EPERM='Operation not permitted'\"" \
    >"$work/src/getlimits"
chmod 755 "$work/src/getlimits"
chmod 755 "$work" "$work/src" "$work/src/rm"

# one-file-system.sh and read-only.sh perform mounts and belong in a private
# mount-namespace system pass. The expensive/OOM tests remain listed: upstream
# skips them before allocation unless explicitly enabled by its own harness.
tests=(cycle d-1 d-2 d-3 dangling-symlink dash-hint deep-1 deep-2
    dir-no-w dir-nonrecur dot-rel empty-immutable-skip empty-inacc ext3-perf
    f-1 fail-eacces hash i-1 i-never i-no-r ignorable inaccessible
    interactive-always interactive-once ir-1 isatty many-dir-entries-vs-OOM
    one-file-system2 r-1 r-2 r-3 r-4 r-root readdir-bug
    rm-readdir-fail rm1 rm2 rm3 rm4 rm5 sunos-1 unread2 unread3 v-slash)
pass=0 skip=0 fail=0
pass_names=() skip_names=() fail_names=()
if id nobody >/dev/null 2>&1; then
    tests+=(fail-2eperm no-give-up)
else
    # These use chroot --user and ownership changes to a configured test user.
    skip=$((skip + 2))
fi
for name in "${tests[@]}"; do
    mkdir "$work/$name"
    cd "$work/$name"
    if [[ -n $run_as ]]; then
        chown "$run_as" "$work/$name"
    fi
    command=(env _RBOX_TEST_NATIVE_COREUTILS=rm
        PATH="$work/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"
        built_programs='rm du chmod chroot'
        srcdir="$source_root" top_srcdir="$source_root"
        abs_srcdir="$source_root/tests/rm" abs_top_srcdir="$source_root"
        abs_top_builddir="$source_root"
        CONFIG_HEADER="$source_root/config.h" LOCALE_FR_UTF8=none
        SHELL=/bin/sh timeout 45s /bin/sh "$source_root/tests/rm/$name.sh")
    set +e
    if [[ -n $run_as ]]; then
        runuser -u "$run_as" -- "${command[@]}" >stdout 2>stderr
    else
        "${command[@]}" >stdout 2>stderr
    fi
    status=$?
    set -e
    case $status in
        0) pass=$((pass + 1)); pass_names+=("$name") ;;
        77) skip=$((skip + 1)); skip_names+=("$name") ;;
        *)
            echo "GNU rm original: $name failed (status=$status)" >&2
            sed -n '1,180p' stdout
            sed -n '1,180p' stderr >&2
            fail=$((fail + 1))
            fail_names+=("$name")
            ;;
    esac
done

echo "GNU rm original: $pass pass, $skip platform/expense skip, $fail fail"
printf 'GNU rm original pass:'; printf ' %s' "${pass_names[@]}"; printf '\n'
printf 'GNU rm original skip:'; printf ' %s' "${skip_names[@]}"; printf '\n'
if ((fail)); then
    printf 'GNU rm original fail:'; printf ' %s' "${fail_names[@]}"; printf '\n'
fi
((fail == 0))
