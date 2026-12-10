#!/bin/bash
# Run the complete GNU Coreutils 9.11 tests/stty directory against Rbox.
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later
set -Eeuo pipefail

rbox=${RBOX_GNU_RBOX:-/src/target/release/rbox}
source_root=${RBOX_GNU_SOURCE:-/opt/src/coreutils-9.11}
build_root=${RBOX_GNU_BUILD:-/opt/build/coreutils-9.11}
pty_source=${RBOX_GNU_STTY_PTY_SOURCE:-/src/tests/gnu/stty-pty.rs}
config_header=${RBOX_GNU_CONFIG_HEADER:-$build_root/lib/config.h}
[[ -f $config_header ]] || config_header=/host/root/bootstrap/sources/coreutils-9.11-single-build/lib/config.h
[[ -x $rbox && -d $source_root/tests/stty && -f $config_header ]] || exit 2

root=$(mktemp -d /tmp/rbox-stty-original.XXXXXX)
trap 'rm -rf "$root"' EXIT HUP INT TERM
mkdir -p "$root/build/src"
ln -s "$rbox" "$root/build/src/stty"

if [[ -n ${RBOX_GNU_STTY_PTY:-} ]]; then
    pty=$RBOX_GNU_STTY_PTY
else
    rustc --edition=2024 -C opt-level=2 -o "$root/pty" "$pty_source" -l util
    pty=$root/pty
fi
if ! RBOX_GNU_STTY_NO_STATE=1 "$pty" /bin/bash -c 'exit 0'; then
    echo "stty-original: PTY harness cannot create a controlling terminal" >&2
    exit 2
fi

common_env() {
    local test_path="$root/build/src:$build_root/src:/tmp/stat-perl:/opt/gnu/coreutils-9.11/bin:/host/usr/bin:/host/bin:/usr/bin:/bin"
    local -a loader_env=()
    if [[ -n ${RBOX_GNU_HOST_ROOT:-} ]]; then
        test_path="$RBOX_GNU_HOST_ROOT/usr/bin:$RBOX_GNU_HOST_ROOT/bin:$test_path"
        [[ -n ${RBOX_GNU_HOST_LD_LIBRARY_PATH:-} ]] &&
            loader_env+=("LD_LIBRARY_PATH=$RBOX_GNU_HOST_LD_LIBRARY_PATH")
        [[ -n ${RBOX_GNU_HOST_PERL5LIB:-} ]] &&
            loader_env+=("PERL5LIB=$RBOX_GNU_HOST_PERL5LIB")
    fi
    env _RBOX_TEST_NATIVE_COREUTILS=stty RBOX_GNU_STTY_NO_STATE=1 \
        LC_ALL=C TZ=UTC0 PATH="$test_path" \
        CC="${CC:-cc}" CFLAGS= LDFLAGS= built_programs=stty \
        "${loader_env[@]}" \
        srcdir="$source_root" top_srcdir="$source_root" \
        abs_top_srcdir="$source_root" abs_top_builddir="$root/build" \
        CONFIG_HEADER="$config_header" RUN_EXPENSIVE_TESTS=yes "$@"
}

pass=0 skip=0 fail=0
run_original() {
    local name=$1 status=0
    mkdir "$root/$name"
    (cd "$root/$name" && common_env timeout 300s "$pty" /bin/bash \
        "$source_root/tests/stty/$name.sh") >"$root/$name.log" 2>&1 || status=$?
    case $status in
        0) pass=$((pass + 1)) ;;
        77) skip=$((skip + 1)); echo "GNU stty original: $name prerequisite skip"; sed -n '1,220p' "$root/$name.log" ;;
        *) fail=$((fail + 1)); echo "FAIL original tests/stty/$name.sh"; sed -n '1,400p' "$root/$name.log" ;;
    esac
}

for name in stty stty-invalid stty-pairs stty-row-col; do
    run_original "$name"
done

# bad-speed.sh injects a C LD_PRELOAD replacement for glibc's cfsetispeed.
# Rbox deliberately has no such foreign-symbol boundary: Rustix encodes the
# Linux termios2 speed fields in safe Rust. Compile and run the unchanged test
# so it must prove that the interposer is inapplicable rather than hiding a
# missing compiler prerequisite.
name=bad-speed
status=0
mkdir "$root/$name"
(cd "$root/$name" && common_env timeout 300s "$pty" /bin/bash \
    "$source_root/tests/stty/$name.sh") >"$root/$name.log" 2>&1 || status=$?
if [[ $status == 77 ]] && grep -q 'LD_PRELOAD interception failed' "$root/$name.log"; then
    skip=$((skip + 1))
    echo 'GNU stty original: bad-speed explicit safe-Rustix boundary skip'
else
    fail=$((fail + 1)); echo "FAIL original tests/stty/$name.sh safe-Rustix status=$status"; sed -n '1,400p' "$root/$name.log"
fi

echo "GNU stty original: $pass applicable pass, $skip applicability skip, $fail fail"
((pass == 4 && skip == 1 && fail == 0))
