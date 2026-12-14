# rust-init in Rustbox

Imported all 59 tracked paths from [atlury/rust-init at 28db74c4](https://github.com/atlury/rust-init/tree/28db74c4c7b38982211281259ca5e6e727cbb8ea). The upstream manifest identifies version 1.0.2 and the MIT license. Rustbox maintains this source independently. It has no dependency on a sibling checkout. It includes the upstream runtime, service examples, configuration, scripts, tests and documentation.

Build from the Rustbox workspace root. Cargo uses the workspace lockfile, target settings and profiles. The nested lockfile and standalone Cargo configuration are retained for provenance. The nested CI file and image scripts belong to the upstream project. The Rustbox installation recipe does not run them.

```sh
cargo build --frozen --release --target aarch64-unknown-linux-musl -p rust-init
cargo build --frozen --release --target x86_64-unknown-linux-musl -p rust-init
```

The [workspace installation](../../GOAL.md) places a single static executable in usr/bin and links both init paths in the staged root. The workspace profile uses size optimization, fat LTO, one code generation unit, symbol stripping and panic abort. The applet forbids unsafe code. The [Linux ABI](../../crates/rustbox-init-abi) uses the local libc definitions and handles child setup, signals, terminal I/O and the other Linux calls. The production executable and ABI both use `no_std` with `alloc`. The [shared musl runtime](../../platform/musl.rs) provides allocation and panic handling. Unit tests use Rust’s standard test harness. Complete implementation proofs remain open.

The [init engine](../../engines/init/src/lib.rs) uses `core` and `alloc` and forbids unsafe code. It owns service account planning, configuration parsing, argument splitting, duration parsing, timer deadlines, restart delays, notification parsing, service names and runlevels, logger promotion and wait status decoding. Configuration discovery, timekeeping and process management remain in the runtime.

## Changes from the import revision

- Plan sysusers.d updates before opening output files. Publish changed files in dependency order and keep unchanged files in place. See the [service identity checks and limits](../../tests/rootfs/README.md#service-identities).
- Share the retry calculation across spawn failures, exits and socket activation. Count retry delays from exit. Use one monotonic timestamp to decide which listeners need polling and which still need a timeout.
- Read configuration once and propagate logger start times along the full chain, including chains longer than 16 edges.
- Decode one level of configuration quoting before parsing service arguments. Preserve internal quotes and empty arguments.
- Recognize module filenames with optional gzip, XZ and Zstandard suffixes. Generate missing module indexes before loading modules and after mounting a modloop. Preserve packaged indexes. Rustbox needs the text modules.dep file for name lookup.
- Make the reload test wait for worker readiness and delivery of the stop request. Check the controlling terminal directly through procfs without relying on a particular ps implementation.
- Keep release and development settings in the root Cargo.toml. The upstream manifest and CI instructions predate the workspace integration.

See [Linux tests and guest boot procedure](../../tests/module-tools/README.md).
