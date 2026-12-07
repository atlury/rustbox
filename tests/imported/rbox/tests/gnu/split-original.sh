#!/bin/bash
# Run GNU Coreutils 9.11's complete original tests/split corpus against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
repo_root=$(CDPATH= cd -- "$script_dir/../.." && pwd)
rbox=${RBOX_GNU_RBOX:-$repo_root/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
gnu_prefix=${RBOX_GNU_PREFIX:-/opt/gnu/coreutils-9.11}
[[ -x $rbox && -d $source_root/tests/split ]] || exit 2
root=$(mktemp -d /tmp/rbox-split-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/bin" "$root/build/src"
ln -s "$rbox" "$root/bin/split"
ln -s "$build_root/src/getlimits" "$root/build/src/getlimits"
ln -s "$gnu_prefix/bin/printf" "$root/build/src/printf"
# `filter.sh` uses xz only as a reversible filter.  Keep this split audit
# independent of the bootstrap image's xz applet: the lossless shim preserves
# stdin, argv-file concatenation, process, pipe, and $FILE behavior.
cat >"$root/bin/xz" <<'EOF'
#!/bin/sh
case ${1:-} in
    --version) echo 'xz test shim 1.0'; exit 0 ;;
    -dc) shift; exec cat "$@" ;;
    -1) shift; exec cat "$@" ;;
    *) exec cat "$@" ;;
esac
EOF
chmod 700 "$root/bin/xz"
tests=(additional-suffix b-chunk fail filter guard-input l-chunk-root l-chunk
    line-bytes lines non-utf8 numeric r-chunk record-sep split-io-err
    suffix-auto-length suffix-length)
pass=0 skip=0 fail=0
for name in "${tests[@]}"; do
    mkdir "$root/$name"
    status=0
    (cd "$root/$name" && env _RBOX_TEST_NATIVE_COREUTILS=split LC_ALL=C TZ=UTC0 FILE=zero.in \
        PATH="$root/bin:$root/build/src:/tmp/stat-perl:$gnu_prefix/bin:/usr/bin:/bin:/tools" \
        built_programs='split getlimits printf' srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$root/build" \
        CONFIG_HEADER="$build_root/lib/config.h" LOCALE_FR_UTF8=none SHELL=/bin/bash \
        timeout 180s /bin/bash "$source_root/tests/split/$name.sh") \
        >"$root/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77)
            skip=$((skip + 1))
            echo "GNU split original: $name prerequisite skip"
            sed -n '1,180p' "$root/$name.log"
            ;;
        *)
            fail=$((fail + 1))
            echo "FAIL original tests/split/$name.sh"
            sed -n '1,320p' "$root/$name.log"
            ;;
    esac
done
echo "GNU split original: $pass pass, $skip prerequisite skip, $fail fail"
((fail == 0))
