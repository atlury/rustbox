#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete unchanged install regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ -f /etc/apk/repositories ]] || {
    echo "install-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE_ROOT:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/install && -d $build_root/src ]] || exit 2

work=$(mktemp -d /tmp/rbox-install-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
mkdir -p "$work/bin" "$work/build/src"
printf '%s\n' '#!/bin/bash' "exec $(printf '%q' "$rbox") install \"\$@\"" \
    >"$work/bin/ginstall"
chmod 755 "$work/bin/ginstall"
ln -s "$rbox" "$work/build/src/ginstall"
for program in "$prefix"/bin/*; do
    name=${program##*/}
    [[ $name == ginstall ]] || ln -s "$program" "$work/bin/$name"
done

common_env()
{
    local test_path="$work/bin:$build_root/src:/usr/bin:/bin"
    local -a loader_env=()
    if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
        test_path="$work/bin:$RBOX_GNU_HOST_ROOT/usr/bin:$RBOX_GNU_HOST_ROOT/bin:$build_root/src:/usr/bin:/bin"
        [[ -n ${RBOX_GNU_HOST_LD_LIBRARY_PATH:-} ]] &&
            loader_env+=("LD_LIBRARY_PATH=$RBOX_GNU_HOST_LD_LIBRARY_PATH")
    fi
    env _RBOX_TEST_NATIVE_COREUTILS=install LC_ALL=C TZ=UTC0 \
        PATH="$test_path" \
        built_programs='ginstall cat chmod chown cmp cp cut date dd env expr grep head id ln ls mkdir mv printf pwd rm sed sort stat tail test timeout touch tr wc' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/config.h" AWK=awk PERL=perl \
        SHELL=/bin/bash "${loader_env[@]}" "$@"
}

pass=0 skip=0 fail=0
for name in basic-1 create-leading d-slashdot install-C-root install-C-selinux \
    install-C install-Z-selinux strip-program trap
do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 180s /bin/bash \
        "$source_root/tests/install/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77)
            skip=$((skip + 1))
            echo "SKIP original tests/install/$name.sh"
            tail -n 8 "$work/$name.log"
            ;;
        *)
            fail=$((fail + 1))
            echo "FAIL original tests/install/$name.sh"
            sed -n '1,520p' "$work/$name.log"
            ;;
    esac
done

echo "GNU install original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0 && pass + skip == 9))
