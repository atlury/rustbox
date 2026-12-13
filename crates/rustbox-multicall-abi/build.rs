fn main() {
    // The Linux-musl target ships its static C runtime; `_Unwind_Resume` and
    // `rust_eh_personality` are stubbed in `lib.rs` for `panic = "abort"`.
    println!("cargo:rustc-link-arg-bins=-lc");
}
