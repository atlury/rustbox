#!/usr/bin/env bash
# Build the separate zpk-rs package engine from its own locked source tree.
set -euo pipefail
src=${1:?zpk-rs directory}
arch=${2:?aarch64 or x86_64}
out=${3:?build directory}
case "$arch" in aarch64|x86_64) ;; *) exit 2 ;; esac
mkdir -p "$out"
out=$(cd "$out" && pwd)
if [[ -n ${ZIG:-} ]]; then
    export ZIG_GLOBAL_CACHE_DIR="$out/zig-cache"
    cat >"$out/cc-$arch" <<'EOF'
#!/usr/bin/env bash
set -eu
args=()
for arg in "$@"; do
    case $arg in --target=*) ;; *) args+=("$arg") ;; esac
done
exec "$ZIG" cc -target "${0##*cc-}-linux-musl" "${args[@]}"
EOF
    printf '%s\n' '#!/bin/sh' 'exec "$ZIG" ar "$@"' >"$out/ar-$arch"
    chmod +x "$out/cc-$arch" "$out/ar-$arch"
    export "CC_${arch}_unknown_linux_musl=$out/cc-$arch"
    export "AR_${arch}_unknown_linux_musl=$out/ar-$arch"
fi
if [[ $(uname -s) == Darwin ]]; then
    export DYLD_LIBRARY_PATH="$(rustc --print sysroot)/lib${DYLD_LIBRARY_PATH:+:$DYLD_LIBRARY_PATH}"
fi
cargo build --frozen --manifest-path "$src/Cargo.toml" --release --target "$arch-unknown-linux-musl" \
    --target-dir "$out" --bin zpk -j"${JOBS:-6}"
