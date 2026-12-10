#!/usr/bin/env bash
# Run GNU Coreutils 9.11's original du regression directory against native Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[ -f /etc/apk/repositories ] || {
    echo "du-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[ -x "$rbox" ] && [ -d "$source_root/tests/du" ] &&
    [ -f "$build_root/lib/config.h" ] || exit 2

work=$(mktemp -d /tmp/rbox-du-original.XXXXXX) || exit 2
chmod 755 "$work"
root_mode=$(stat -c %a /)
proc_mode=$(stat -c %a /proc)
shell_mode=$(stat -c %a /bin/bash)
cleanup()
{
    chmod "$shell_mode" /bin/bash
    chmod "$proc_mode" /proc
    chmod "$root_mode" /
    rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM
mkdir "$work/bin"
ln -s "$rbox" "$work/bin/du"

test_path="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
test_cc=gcc
loader_env=()
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    test_path="$work/bin:$build_root/src:/opt/gnu/coreutils-9.11/bin:$RBOX_GNU_HOST_ROOT/usr/bin:$RBOX_GNU_HOST_ROOT/bin:$RBOX_GNU_HOST_ROOT/usr/sbin:$RBOX_GNU_HOST_ROOT/sbin:/usr/bin:/bin"
    [[ -n ${RBOX_GNU_HOST_LD_LIBRARY_PATH:-} ]] &&
        loader_env+=("LD_LIBRARY_PATH=$RBOX_GNU_HOST_LD_LIBRARY_PATH")
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    test_cc=${RBOX_GNU_HOST_CC:-"$RBOX_GNU_HOST_ROOT/usr/bin/gcc --sysroot=$RBOX_GNU_HOST_ROOT"}
    ln -sf "$RBOX_GNU_HOST_ROOT/usr/bin/gawk" "$work/bin/awk"
fi
if [[ -n ${RBOX_GNU_SETPRIV:-} ]]; then
    chmod 755 / /proc /bin/bash
fi

common_env()
{
    env _RBOX_TEST_NATIVE_COREUTILS=du LC_ALL=C TZ=UTC0 PATH="$test_path" \
        "${loader_env[@]}" PERL5LIB="$test_perl5lib" \
        CC="$test_cc" CFLAGS= LDFLAGS= \
        built_programs='du wc' srcdir="$source_root" abs_srcdir="$source_root" \
        top_srcdir="$source_root" abs_top_srcdir="$source_root" abs_top_builddir="$build_root" \
        CONFIG_HEADER="$build_root/lib/config.h" AWK=awk PERL=perl SHELL=/bin/bash "$@"
}

pass=0 skip=0 fail=0
for test_file in "$source_root"/tests/du/*.sh; do
    name=${test_file##*/}; name=${name%.sh}
    mkdir "$work/$name"
    status=0 runner=(/bin/bash)
    if [[ $name == inacc-dest || $name == inacc-dir ||
          $name == inaccessible-cwd || $name == no-x ]] &&
        [[ -n ${RBOX_GNU_SETPRIV:-} ]]; then
        chown 1000:1000 "$work/$name"
        runner=("$RBOX_GNU_SETPRIV" --reuid=1000 --regid=1000 --clear-groups /bin/bash)
    fi
    (cd "$work/$name" && common_env timeout 180s "${runner[@]}" "$test_file") \
        >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "SKIP original tests/du/$name.sh"
            sed -n '/skipped test:/p;/requires /p;/missing prerequisite/p' "$work/$name.log" | tail -n 4 ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/du/$name.sh"
           sed -n '1,260p' "$work/$name.log" ;;
    esac
done

echo "GNU du original: $pass pass, $skip classified/prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
