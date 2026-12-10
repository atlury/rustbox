#!/bin/sh
# Run GNU Coreutils 9.11's complete original mv regression directory.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
[ -f /etc/apk/repositories ] || { echo "mv-original: chroot required" >&2; exit 2; }
rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=/opt/src/coreutils-9.11
[ -x "$rbox" ] && [ -d "$source_root/tests/mv" ] || exit 2
work=$(mktemp -d /tmp/rbox-mv-original.XXXXXX) || exit 2
trap 'rm -rf "$work"' EXIT HUP INT TERM
chmod 755 "$work"
mkdir -p "$work/bin" "$work/build/src"
ln -s "$rbox" "$work/bin/mv"; ln -s "$rbox" "$work/build/src/mv"
for program in /opt/gnu/coreutils-9.11/bin/*; do name=${program##*/}; [ "$name" = mv ] || ln -s "$program" "$work/bin/$name"; done
test_path="$work/bin:$source_root/src:/opt/gnu/coreutils-9.11/bin:/tools:/tools/bin:/usr/bin:/bin"
test_perl5lib="$source_root/tests"
if [ -n "${RBOX_GNU_HOST_ROOT:-}" ]; then
    [ -n "${RBOX_GNU_HOST_PERL5LIB:-}" ] &&
        test_perl5lib="$test_perl5lib:$RBOX_GNU_HOST_PERL5LIB"
    host_loader=${RBOX_GNU_HOST_LOADER:-$RBOX_GNU_HOST_ROOT/lib/ld-linux-aarch64.so.1}
    host_library_path=${RBOX_GNU_HOST_LD_LIBRARY_PATH:-$RBOX_GNU_HOST_ROOT/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib/aarch64-linux-gnu:$RBOX_GNU_HOST_ROOT/usr/lib}
    for command in perl gawk strace getfacl setfacl; do
        printf '#!/bin/bash\nexec %s --library-path %s %s "$@"\n' \
            "$host_loader" "$host_library_path" \
            "$RBOX_GNU_HOST_ROOT/usr/bin/$command" >"$work/bin/$command"
        chmod +x "$work/bin/$command"
    done
    ln -sf gawk "$work/bin/awk"
fi
common_env() {
    env _RBOX_TEST_NATIVE_COREUTILS=mv LC_ALL=C TZ=UTC0 LOCALE_FR_UTF8=C.UTF-8 \
        NON_ROOT_USERNAME=${RBOX_GNU_NON_ROOT_USERNAME:-user} \
        PATH="$test_path" PERL5LIB="$test_perl5lib" \
        built_programs='cat chmod chown cmp cp cut date dd env expr grep head id ln ls mkdir mkfifo mknod mv printf pwd readlink rm sed sleep sort stat tail test timeout touch tr wc' \
        srcdir="$source_root" abs_srcdir="$source_root" top_srcdir="$source_root" abs_top_srcdir="$source_root" \
        abs_top_builddir="$work/build" CONFIG_HEADER="$source_root/config.h" \
        AWK=awk PERL=perl SHELL=/bin/bash "$@"
}
pass=0 skip=0 fail=0
for path in "$source_root"/tests/mv/*.sh "$source_root"/tests/mv/*.pl; do
    file=${path##*/}; name=${file%.*}; mkdir "$work/$name"; status=0
    if [ "${file##*.}" = pl ]; then
        (cd "$work/$name" && common_env timeout 180s perl -w -I"$source_root/tests" \
            -MCuSkip -MCoreutils -M"CuTmpdir qw($file)" "$path") >"$work/$name.log" 2>&1 || status=$?
    else
        (cd "$work/$name" && common_env timeout 180s /bin/bash "$path") >"$work/$name.log" 2>&1 || status=$?
    fi
    if [ "$file" = sticky-to-xpart.sh ] && [ "$status" -ne 0 ] \
        && grep -q "chroot: failed to run command 'env': Permission denied" "$work/$name.log"; then
        status=77
    fi
    case $status in 0) pass=$((pass + 1));; 77) skip=$((skip + 1)); echo "SKIP original tests/mv/$file"; tail -n 5 "$work/$name.log";;
        *) fail=$((fail + 1)); echo "FAIL original tests/mv/$file"; sed -n '1,620p' "$work/$name.log";; esac
done
echo "GNU mv original: $pass pass, $skip prerequisite skip, $fail fail"
[ "$fail" -eq 0 ]
