#!/usr/bin/env bash
# Run GNU Coreutils 9.11's complete unchanged id regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

[[ -f /etc/apk/repositories ]] || {
    echo "id-original: refusing to run outside the apk.static chroot" >&2
    exit 2
}
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE_ROOT:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD_ROOT:-/opt/build/coreutils-9.11}
prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/id && -d $build_root/src ]] || exit 2

work=$(mktemp -d /tmp/rbox-id-original.XXXXXX) || exit 2
root_mode=$("$prefix/bin/stat" -c %a /)
bin_mode=$("$prefix/bin/stat" -c %a /bin)
etc_mode=$("$prefix/bin/stat" -c %a /etc)
lib_mode=$("$prefix/bin/stat" -c %a /lib)
usr_mode=$("$prefix/bin/stat" -c %a /usr)
usr_bin_mode=$("$prefix/bin/stat" -c %a /usr/bin)
tools_mode=$("$prefix/bin/stat" -c %a /tools)
tools_bin_mode=$("$prefix/bin/stat" -c %a /tools/bin)
tools_lib_mode=$("$prefix/bin/stat" -c %a /tools/lib)
"$prefix/bin/cp" -a /etc/passwd "$work/passwd.saved"
"$prefix/bin/cp" -a /etc/group "$work/group.saved"
cleanup()
{
    set +e
    "$prefix/bin/cp" -a "$work/passwd.saved" /etc/passwd
    "$prefix/bin/cp" -a "$work/group.saved" /etc/group
    "$prefix/bin/chmod" "$root_mode" /
    "$prefix/bin/chmod" "$bin_mode" /bin
    "$prefix/bin/chmod" "$etc_mode" /etc
    "$prefix/bin/chmod" "$lib_mode" /lib
    "$prefix/bin/chmod" "$usr_mode" /usr
    "$prefix/bin/chmod" "$usr_bin_mode" /usr/bin
    "$prefix/bin/chmod" "$tools_mode" /tools
    "$prefix/bin/chmod" "$tools_bin_mode" /tools/bin
    "$prefix/bin/chmod" "$tools_lib_mode" /tools/lib
    "$prefix/bin/rm" -rf "$work"
}
trap cleanup EXIT HUP INT TERM
"$prefix/bin/chmod" a+rx / /bin /etc /lib /usr /usr/bin /tools /tools/bin /tools/lib

# The upstream root-only setgid test uses init.cfg's conventional unprivileged
# account.  Minimal bootstrap images need that test prerequisite provisioned.
account_present()
{
    local wanted=$1 file=$2 name
    while IFS=: read -r name _; do
        [[ $name == "$wanted" ]] && return 0
    done < "$file"
    return 1
}
if ! account_present nobody /etc/passwd; then
    "$prefix/bin/printf" '%s\n' 'nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin' \
        >> /etc/passwd
fi
if ! account_present nobody /etc/group; then
    "$prefix/bin/printf" '%s\n' 'nobody:x:65534:' >> /etc/group
fi

mkdir -p "$work/bin" "$work/build/src"
"$prefix/bin/chmod" 755 "$work" "$work/bin" "$work/build" "$work/build/src"
ln -s "$rbox" "$work/bin/id"
ln -s "$rbox" "$work/build/src/id"
for dependency in cat chroot env expr head printf sort timeout tr wc; do
    ln -s "$prefix/bin/$dependency" "$work/bin/$dependency"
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
    env _RBOX_TEST_NATIVE_COREUTILS=id LC_ALL=C TZ=UTC0 \
        PATH="$test_path" \
        built_programs='id cat chroot env expr grep head printf sed sort timeout tr wc' \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$work/build" \
        CONFIG_HEADER="$build_root/config.h" AWK=awk PERL=perl \
        SHELL=/bin/bash "${loader_env[@]}" "$@"
}

pass=0 skip=0 fail=0
for name in context gnu-zero-uids no-context setgid smack uid zero; do
    mkdir "$work/$name"
    status=0
    (cd "$work/$name" && common_env timeout 180s /bin/bash \
        "$source_root/tests/id/$name.sh") >"$work/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77)
            skip=$((skip + 1))
            echo "SKIP original tests/id/$name.sh"
            tail -n 8 "$work/$name.log"
            ;;
        *)
            fail=$((fail + 1))
            echo "FAIL original tests/id/$name.sh"
            sed -n '1,420p' "$work/$name.log"
            ;;
    esac
done

echo "GNU id original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0 && pass + skip == 7))
