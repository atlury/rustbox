#!/bin/sh
# Run at the repository root with rust-src and the Linux GNU targets installed.
set -eu
out=$PWD/target/archive-codecs/san
mkdir -p "$out"
cd "$out"
cat >Cargo.toml <<'TOML'
[workspace]
[package]
name = "archive-check"
version = "0.1.0"
edition = "2024"
[lib]
path = "../../../tests/archive-codecs/instrument.rs"
crate-type = ["staticlib"]
[dependencies]
rustbox-generator-abi = {path="../../../crates/rustbox-multicall-abi",default-features=false}
rustbox-sys = {path="../../../crates/rustbox-sys"}
rustbox-primitive-core = {path="../../../engines/primitive-core"}
rustbox-compression = {path="../../../engines/compression"}
rustbox-cpio = {path="../../../engines/cpio"}
rustbox-tar = {path="../../../engines/tar"}
libc = {path="../../../platform/libc",default-features=false}
[profile.release]
opt-level=1
lto="fat"
codegen-units=1
panic="abort"
debug=1
TOML
export CARGO_TARGET_DIR=$out/target
cargo generate-lockfile --offline
# Exercise the production entry point with glibc's pthread implementation.
mkdir -p cli
cat >cli/Cargo.toml <<'TOML'
[workspace]
[package]
name="archive-cli"
version="0.1.0"
edition="2024"
[lib]
crate-type=["staticlib"]
path="../../../../crates/rustbox-multicall-abi/src/bin/rustbox-archive.rs"
[dependencies]
rustbox-generator-abi={path="../../../../crates/rustbox-multicall-abi",default-features=false}
rustbox-sys={path="../../../../crates/rustbox-sys"}
rustbox-archive={path="../../../../applets/archive"}
libc={path="../../../../platform/libc",default-features=false}
[profile.release]
panic="abort"
opt-level="s"
strip="none"
TOML
cargo generate-lockfile --offline --manifest-path cli/Cargo.toml
for arch in aarch64 x86_64; do
    triple=$arch-unknown-linux-gnu
    mkdir -p "$arch"
    unset RUSTFLAGS
    cargo build --frozen --release --target "$triple" --manifest-path cli/Cargo.toml
    cp "$CARGO_TARGET_DIR/$triple/release/libarchive_cli.a" "$arch/cli.a"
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
        cp "$CARGO_TARGET_DIR/$triple/release/libarchive_check.a" "$dir/main.a"
    done
done
