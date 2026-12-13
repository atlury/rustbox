#!/bin/sh
# Run from the Rustbox root after caching the dependencies in this trial's lockfile.
set -eu
export CARGO_TARGET_DIR="$PWD/target/archive-codecs/trial"
export RUSTC_WRAPPER="$PWD/tests/archive-codecs/strict.py"
if test "$(uname)" = Darwin; then
    export RUSTBOX_LLVM_LIB="$(rustc --print sysroot)/lib"
fi
cd tests/archive-codecs
for profile in shared split small; do
    case "$profile" in
        shared) set -- ;;
        split) set -- --no-default-features --features split ;;
        small) set -- --features small-xz ;;
    esac
    cargo build --frozen --release --target aarch64-unknown-linux-musl --target x86_64-unknown-linux-musl "$@"
    for arch in aarch64 x86_64; do
        dest=$CARGO_TARGET_DIR/$arch
        src=$CARGO_TARGET_DIR/$arch-unknown-linux-musl/release
        mkdir -p "$dest"
        cp "$src/codec" "$dest/$profile"
        if test "$profile" = shared; then cp "$src/archive" "$dest/archive"; fi
        wc -c "$dest/$profile"
    done
done
