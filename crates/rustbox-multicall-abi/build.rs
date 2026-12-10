fn main() {
    // The Linux-musl target ships its static C runtime and unwinder.
    println!("cargo:rustc-link-arg-bins=-lunwind");
    println!("cargo:rustc-link-arg-bins=-lc");
}
