# rust-init in Rustbox

Imported all 59 tracked paths from [atlury/rust-init at 28db74c4](https://github.com/atlury/rust-init/tree/28db74c4c7b38982211281259ca5e6e727cbb8ea). The upstream manifest identifies version 1.0.2 and the MIT license. This copy has no dependency on a sibling checkout. It includes the upstream runtime, service examples, configuration, scripts, tests and documentation.

Build from the Rustbox workspace root. Cargo uses the workspace lockfile, target settings and profiles. The nested lockfile and standalone Cargo configuration are retained for provenance. The nested CI file and image scripts belong to the upstream project. The Rustbox installation recipe does not run them.

```sh
cargo build --frozen --release --target aarch64-unknown-linux-musl -p rust-init
cargo build --frozen --release --target x86_64-unknown-linux-musl -p rust-init
```

The [workspace installation](../../GOAL.md) places a single static executable in usr/bin and links both init paths in the staged root. The workspace profile uses size optimization, fat LTO, one code generation unit, symbol stripping and panic abort. The applet retains upstream use of the Rust standard library and unsafe system calls. Its migration to the Rustbox platform interface and full implementation proofs are open.

## Changes from the import revision

- Decode one level of configuration quoting before parsing service arguments. Preserve internal quotes and empty arguments.
- Recognize module filenames with optional gzip, XZ and Zstandard suffixes. Generate missing module indexes before loading modules and after mounting a modloop. Preserve packaged indexes. Rustbox needs the text modules.dep file for name lookup.
- Make the reload test wait for worker readiness and delivery of the stop request. Check the controlling terminal directly through procfs without relying on a particular ps implementation.
- Keep release and development settings in the root Cargo.toml. The standalone source checkout carries its own updated release profile.

See [Linux tests and guest boot procedure](../../tests/module-tools/README.md).
