fn main() {
    // Pass -lc at the end of bin link args so static musl only pulls referenced objects.
    println!("cargo:rustc-link-arg-bins=-lc");
}
