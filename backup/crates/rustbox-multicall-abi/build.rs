// SPDX-License-Identifier: GPL-3.0-or-later
use std::env;

fn main() {
    println!("cargo::rerun-if-changed=freestanding.ld");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64")
        && env::var("CARGO_CFG_PANIC").as_deref() == Ok("abort")
        && env::var("PROFILE").as_deref() == Ok("release")
    {
        let dir = env::var("CARGO_MANIFEST_DIR").unwrap();
        println!("cargo::rustc-link-arg-bin=rustbox-freestanding=-T{dir}/freestanding.ld");
    }
}
