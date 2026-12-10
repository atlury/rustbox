#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete tests/df directory against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
export LC_ALL=C TZ=UTC0

[[ -f /etc/apk/repositories ]] || { echo "df-original: refusing to run outside the apk.static chroot" >&2; exit 2; }
[[ ! -e /proc/self/status ]] || { echo "df-original: /proc must be unmounted for isolated tests" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/df && -f $build_root/lib/config.h ]] || exit 2
work=$(mktemp -d /tmp/rbox-df-original.XXXXXX) || exit 2
chmod 755 "$work"
root_mode=$(stat -c %a /)
proc_mode=$(stat -c %a /proc)

# Supply one deterministic mountinfo record without mounting proc.  This lets
# portable upstream cases exercise mount metadata without seeing host mounts.
dev=$(stat -c %d /) || exit 2
major=$(( (dev >> 8 & 0xfff) | (dev >> 32 & ~0xfff) ))
minor=$(( (dev & 0xff) | (dev >> 12 & ~0xff) ))
mkdir -p /proc/self
printf '1 0 %s:%s / / rw,relatime - ext4 / rw\n' "$major" "$minor" >/proc/self/mountinfo
cleanup() {
    rm -f /proc/self/mountinfo
    rmdir /proc/self 2>/dev/null || :
    chmod "$proc_mode" /proc
    chmod "$root_mode" /
    rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/df"
ln -s "$rbox" "$work/build/src/df"
for dependency in cat env expr head ln mkdir mkfifo printf sort stat tail timeout touch tr uniq wc; do
    [[ -x /opt/gnu/coreutils-9.11/bin/$dependency ]] && \
        ln -s "/opt/gnu/coreutils-9.11/bin/$dependency" "$work/bin/$dependency"
done

test_path="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
test_cc=gcc
loader_env=()
if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
    test_path="$work/bin:$build_root/src:$source_root/src:/opt/gnu/coreutils-9.11/bin:$RBOX_GNU_HOST_ROOT/usr/bin:$RBOX_GNU_HOST_ROOT/bin:$RBOX_GNU_HOST_ROOT/usr/sbin:$RBOX_GNU_HOST_ROOT/sbin:/usr/bin:/bin"
    [[ -n ${RBOX_GNU_HOST_LD_LIBRARY_PATH:-} ]] &&
        loader_env+=("LD_LIBRARY_PATH=$RBOX_GNU_HOST_LD_LIBRARY_PATH")
    [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    test_cc=${RBOX_GNU_HOST_CC:-"$RBOX_GNU_HOST_ROOT/usr/bin/gcc --sysroot=$RBOX_GNU_HOST_ROOT"}
    ln -sf "$RBOX_GNU_HOST_ROOT/usr/bin/gawk" "$work/bin/awk"
fi

# sync.sh verifies syscall ordering with strace.  Inject a successful sync
# return so the unchanged upstream test observes the call without triggering
# a host-wide writeback that can make the test server unresponsive.
if [[ -n ${RBOX_GNU_STRACE:-} ]]; then
    printf '#!/bin/bash\nexec %q -e inject=sync:retval=0 "$@"\n' \
        "$RBOX_GNU_STRACE" >"$work/bin/strace"
    chmod +x "$work/bin/strace"
fi
nonroot_source=
if [[ -n ${RBOX_GNU_SETPRIV:-} ]]; then
    chmod 755 / /proc
    nonroot_source="$work/nonroot-source"
    /opt/gnu/coreutils-9.11/bin/cp -a "$source_root" "$nonroot_source"
    chmod -R a+rX "$nonroot_source"
fi

common_env()
{
    local configured_source=${RBOX_GNU_TEST_SOURCE:-$source_root}
    env _RBOX_TEST_NATIVE_COREUTILS=df LC_ALL=C TZ=UTC0 PATH="$test_path" \
        "${loader_env[@]}" PERL5LIB="$test_perl5lib" CC="$test_cc" CFLAGS= LDFLAGS= \
        built_programs='df cat cmp env expr grep head ln mkdir mkfifo printf sed sort stat tail timeout touch tr uniq wc' \
        srcdir="$configured_source" top_srcdir="$configured_source" abs_top_srcdir="$configured_source" \
        abs_top_builddir="$build_root" CONFIG_HEADER="$build_root/lib/config.h" \
        AWK=awk PERL=perl SHELL=/bin/bash RUN_VERY_EXPENSIVE_TESTS=no "$@"
}

pass=0 skip=0 fail=0
run_shell()
{
    local name=$1 status=0 expensive= runner=/bin/bash test_source=$source_root
    mkdir -p "$work/$name"
    [[ $name == sync ]] && expensive=RUN_VERY_EXPENSIVE_TESTS=yes
    if [[ $name == unreadable || $name == no-mtab-status-masked-proc ]] &&
        [[ -n ${RBOX_GNU_SETPRIV:-} ]]; then
        chown 65534:65534 "$work/$name"
        runner="$RBOX_GNU_SETPRIV --reuid=65534 --regid=65534 --clear-groups /bin/bash"
        test_source=$nonroot_source
    fi
    (cd "$work/$name" && RBOX_GNU_TEST_SOURCE="$test_source" \
        common_env ${expensive:+"$expensive"} timeout 180s \
        $runner \
        "$test_source/tests/df/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1));;
        77) skip=$((skip + 1)); echo "SKIP original tests/df/$name.sh"
            sed -n '/skipped test:/p;/requires /p;/missing prerequisite/p' "$work/$name.log" | tail -n 4;;
        *) fail=$((fail + 1)); echo "FAIL original tests/df/$name.sh"; sed -n '1,720p' "$work/$name.log";;
    esac
}

for test_program in "$source_root"/tests/df/*.sh; do
    name=${test_program##*/}
    name=${name%.sh}
    run_shell "$name"
done

echo "GNU df original: $pass pass, $skip prerequisite skip, $fail fail"
((pass + skip == 14 && fail == 0))
