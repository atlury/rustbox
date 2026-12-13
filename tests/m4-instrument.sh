#!/bin/sh
# Build the real no_std entry point as a static archive for linking against
# the target's GNU libc and Rust sanitizer runtime. Run from the project root.
set -eu
out=$PWD/target/qualify/san
mkdir -p "$out"
cd "$out"
cat >Cargo.toml <<'MANIFEST'
[workspace]
[package]
name = "m4-instrumented"
version = "0.1.0"
edition = "2024"

[lib]
path = "../../../crates/rustbox-multicall-abi/src/bin/m4.rs"
crate-type = ["staticlib"]

[dependencies]
rustbox-generator-abi = {path="../../../crates/rustbox-multicall-abi",default-features=false,features=["m4"]}
rustbox-primitives = {path="../../../applets/primitives"}
rustbox-sys = {path="../../../crates/rustbox-sys"}
libc = {path="../../../platform/libc",default-features=false}

[profile.release]
opt-level=1
lto="fat"
codegen-units=1
panic="abort"
debug=1
MANIFEST
export CARGO_TARGET_DIR=$out/target
cargo generate-lockfile --offline
for arch in "$@"; do
    case $arch in
        aarch64|x86_64) ;;
        *) echo "supply Linux architectures aarch64 or x86_64" >&2; exit 2 ;;
    esac
    triple=$arch-unknown-linux-gnu
    for mode in checked address memory; do
        dir=$arch/$mode
        mkdir -p "$dir"
        export RUSTFLAGS="-Zub-checks=yes -Cforce-frame-pointers=yes -Coverflow-checks=yes"
        if test "$mode" != checked; then
            export RUSTFLAGS="$RUSTFLAGS -Zsanitizer=$mode"
            rt=asan
            if test "$mode" = memory; then rt=msan; fi
            cp "$(rustc --print target-libdir --target "$triple")"/librustc-*_rt."$rt".a "$dir/runtime.a"
        fi
        cargo build -Zbuild-std=core,alloc --frozen --release --target "$triple"
        cp "$CARGO_TARGET_DIR/$triple/release/libm4_instrumented.a" "$dir/main.a"
    done
done
