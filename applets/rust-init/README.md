# Rustbox init

This is the maintained Rustbox PID 1 and service supervisor. Build from the Rustbox workspace root with `cargo build --frozen --release --target aarch64-unknown-linux-musl -p rust-init` or use `x86_64-unknown-linux-musl` for x86_64. The [workspace Makefile](../../Makefile) stages the executable and both init links. It leaves deployment configuration to the image builder.

[Runtime](RUNTIME.md) · [Import history](UPSTREAM.md) · [Linux tests](../../tests/module-tools/README.md)
