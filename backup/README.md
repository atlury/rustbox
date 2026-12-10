# Rustbox

Rustbox is a single freestanding static Linux x86-64 multicall executable. Run `rustbox APPLET [ARGS...]` or install links under the applet names. Each applet uses the same shared runtime and enters through its manifest policy. The [implementation plan](docs/implementation-plan.md) tracks the seven engineering requirements.

## Restricted mount operation

Elevated Rustbox user mounts require a kernel that returns both mount IDs from
`statx`, including `STATX_MNT_ID_UNIQUE`. The parent directories must be
root-owned and writable only by root. Mount ownership records in
`/run/mount/utab` carry the unique ID. An administrator must unmount older
user mounts whose records lack that ID.

Restricted Rustbox callers serialize changes with `/run/mount/rustbox-mount.lock`.
Other privileged mount managers operating concurrently on those same targets
must coordinate with that lock. Linux resolves the final `umount2` by pathname,
so an out-of-band replacement between identity verification and the syscall is
outside the lock's protection. If ownership registration fails after a mount,
administrator cleanup may be required.

## Repository Layout

| Path | Role |
| :--- | :--- |
| `src/` | Top-level multicall binary dispatcher and registry |
| `crates/rustbox-core/` | `#![no_std]`, `#![forbid(unsafe_code)]` core parsers, compression, TLS 1.3, ext2/3/4, regex, and POSIX primitives |
| `crates/rustbox-applets/` | `#![no_std]`, `#![forbid(unsafe_code)]` applet engines (190 manifest applets) |
| `crates/rustbox-sys/` | Quarantined `Sys` trait, raw `x86_64` Linux syscalls (`freestanding`), and host/mock backends |
| `crates/rustbox-multicall-abi/` | Quarantined `#![no_main]` freestanding ELF entrypoint (`freestanding_main.rs` -> `rustbox-freestanding`) |
| `proofs/` | Sorry-free Lean 4 specifications (`47` `.lean` files) and TLA+ TLC specs (`5` `.tla` modules in `proofs/tla/`) |
| `specs/` | Applet completeness manifest plus parsed POSIX.1-2024, HTML, and GNU `.uapi` denominators |
| `upstream/` | Pinned upstream release metadata, PGP keys, applet manifest, and standards pins |
| `scripts/` | Build/container wrapper, source/completeness audits, and POSIX/HTML/`.uapi` verification runners |
| `evidence/` | Machine-generated conformance and specification denominator receipts |

## Build & Verification Commands

```sh
# 1. Safe-crate & Lean4 invariant audit
python3 scripts/audit_safe_rust.py

# 2. Applet completeness audit (zero Tier-3 stubs)
python3 scripts/audit_applet_completeness.py

# 3. Host workspace unit tests (zero warnings)
RUSTFLAGS="-D warnings" cargo test --workspace --offline

# 4. Build and install the multicall on Linux x86_64 with GNU ld.bfd or LLD.
RUSTFLAGS="-D warnings -C relocation-model=static -C panic=abort -C link-arg=-no-pie -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-Wl,--gc-sections,--build-id=sha1" \
  cargo rustc --release --offline --target x86_64-unknown-linux-gnu -p rustbox-multicall-abi \
    --bin rustbox-freestanding --features freestanding -- -C llvm-args=--enable-machine-outliner=always
install -Dm755 target/x86_64-unknown-linux-gnu/release/rustbox-freestanding target/bin/rustbox
target/bin/rustbox --list

# 5. Executable POSIX.1-2024, specification denominator & QEMU Linux VM gates
python3 scripts/run_vm_privileged_tests.py
python3 scripts/run_posix_conformance.py
python3 scripts/run_html_denominator_tests.py
python3 scripts/gen_and_run_uapi_tests.py
```

## Verification Summary (Canonical Stripped ELF)

### Gates & Specification Denominators

| Check | Result | Receipt |
| :--- | :--- | :--- |
| Safe-crate & proof audit (`audit_safe_rust.py`) | `339` safe files (`0` raw pointers, `0` `unsafe`), `6` quarantined boundary files, `47` sorry-free Lean files | — |
| Applet completeness (`audit_applet_completeness.py`) | `578` applets (`38` Tier 1, `540` Tier 2, `0` Tier 3 stubs) | `specs/applet-completeness.json` |
| Host workspace unit & parser fuzz tests (`-D warnings`) | `386 passed; 0 failed` (`0` warnings, incl. `4` in-process parser/corruption fuzz suites) | — |
| TLA+ TLC concurrency & crash models (`run_tla_models.py`) | `9/9` matched (`4/4` buggy races reproduced; `5/5` fixed/safe models clean) | `evidence/tla-model-checking.json` |
| QEMU Linux `6.12.120-0-virt` VM privileged suite (`run_vm_privileged_tests.py`) | `21/21` passed (`0` failed, `67.28s`; 100% pure-Rustbox PID-1 initramfs, scratch `virtio-blk` disks, `kmod`, `losetup`, `ext4`, `swap`, `zramctl`, `ip`/`ping`, `unshare`/`nsenter`/`chroot`/`switch_root`/`pivot_root`, `shadow`/`su`, `script`/`stty` PTY) | `evidence/vm-privileged-tests.json` |
| Docker differential & cross-codec fuzzing (`run_differential_fuzz.py`) | `2,840/2,840` passed (`compression 960`, `tar 240`, `e2fsprogs 90`, `regex/script 550`, `coreutils 1000`) | `evidence/differential-fuzz.json` |
| External suites (`run_external_rbox_suites.py`) | `rboxc` `63/63` (`100%`), `rbox` `684/693`, `rboxv` `807/874` | `evidence/external-rbox-suites.json` |
| Track 4 consolidated summary | Boundary minimization, fuzzing, VM, external suites, Lean 4 & TLA+ receipts | `evidence/track4-summary.json` |
| POSIX.1-2024 conformance (`run_posix_conformance.py`) | `53/53 passed` (`failed = 0`) | `evidence/posix-2024-conformance.json` |
| Universal HTML denominator (`run_html_denominator_tests.py`) | `15,731 PASS / 997 GUARDED / 645 EXCLUDED_BY_DESIGN / 0 UNIMPLEMENTED / 0 FAIL` (`+ 15,718` XBD/XSH/XRAT) | `evidence/html-denominator-summary.json` |
| POSIX XCU `.uapi` denominator (`gen_and_run_uapi_tests.py`) | `10,679 PASS / 24 GUARDED / 0 UNIMPLEMENTED / 0 FAIL` (`10,703` items) | `evidence/posix-xcu-uapi-denominator.json` |
| GNU `.gnu.uapi` denominator (`gen_and_run_uapi_tests.py`) | `10,577 PASS / 4,653 GUARDED / 392 EXCLUDED_BY_DESIGN / 0 UNIMPLEMENTED / 0 FAIL` (`15,622` items) | `evidence/gnu-uapi-denominator.json` |

### 30-Package Upstream Testsuite Sweep

Executed against the canonical freestanding static ELF: **`6,690` passed, `7` failed, `509` skipped, `9` xfailed, `1` error** across `7,216` total tests (`0` timeouts; **`26/30` suites at `0` failures**):

| Package | Version | Total | Pass | Fail | Skip | XFail | Err | Notes |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| `acl` | `2.4.0` | 16 | 14 | 0 | 0 | 2 | 0 | `100%` pass |
| `attr` | `2.6.0` | 3 | 2 | 0 | 1 | 0 | 0 | `100%` non-skipped pass |
| `bc` | `1.08.2` | 18 | 18 | 0 | 0 | 0 | 0 | `100%` pass |
| `bison` | `3.8.2` | 776 | 712 | 0 | 64 | 0 | 0 | `100%` non-skipped pass |
| `coreutils` | `9.12` | 761 | 617 | 0 | 143 | 0 | 1 | `0` failures (`1` harness error: `tests/rm/deep-2.sh`) |
| `curl` | `8.23.0` | 1277 | 1277 | 0 | 0 | 0 | 0 | `100%` CLI suite pass |
| `diffutils` | `3.12` | 33 | 32 | 0 | 1 | 0 | 0 | `100%` non-skipped pass |
| `e2fsprogs` | `1.47.4` | 407 | 401 | 0 | 6 | 0 | 0 | `100%` runnable `.ok` (`0` fail) |
| `file` | `5.48` | 83 | 83 | 0 | 0 | 0 | 0 | `100%` pass |
| `findutils` | `4.10.0` | 996 | 952 | 0 | 44 | 0 | 0 | `100%` non-skipped pass |
| `flex` | `2.6.4` | 114 | 114 | 0 | 0 | 0 | 0 | `100%` pass |
| `gawk` | `5.4.0` | 632 | 632 | 0 | 0 | 0 | 0 | `100%` pass |
| `grep` | `3.12` | 128 | 114 | 0 | 14 | 0 | 0 | `100%` non-skipped pass |
| `gzip` | `1.14` | 30 | 29 | 0 | 1 | 0 | 0 | `100%` non-skipped pass |
| `inetutils` | `2.8` | 17 | 12 | 0 | 5 | 0 | 0 | `100%` non-skipped pass |
| `iproute2` | `7.3.0` | 19 | 18 | 1 | 0 | 0 | 0 | Only `add_type_bareudp.t` (`CONFIG_BAREUDP` absent in container kernel) |
| `kmod` | `34.3` | 16 | 12 | 4 | 0 | 0 | 0 | `12/12` non-`LD_PRELOAD` pass (`4` `LD_PRELOAD` tests N/A for static ELF) |
| `less` | `710` | 1 | 0 | 1 | 0 | 0 | 0 | Upstream `lesstest` requires `-DLESSTEST` compile-time hook |
| `lz4` | `1.11.1` | 20 | 20 | 0 | 0 | 0 | 0 | `100%` pass |
| `m4` | `1.4.21` | 242 | 242 | 0 | 0 | 0 | 0 | `100%` pass |
| `ncurses` | `6.6` | 0 | 0 | 0 | 0 | 0 | 0 | Header compile check passes; no CLI test target shipped |
| `patch` | `2.8` | 49 | 49 | 0 | 0 | 0 | 0 | `100%` pass |
| `pkgconf` | `3.0.11` | 355 | 350 | 0 | 5 | 0 | 0 | `100%` non-skipped pass |
| `procps-ng` | `4.0.7` | 167 | 158 | 0 | 9 | 0 | 0 | `100%` non-skipped pass |
| `sed` | `4.10` | 362 | 309 | 0 | 53 | 0 | 0 | `100%` non-skipped pass |
| `shadow` | `4.20.4` | 8 | 8 | 0 | 0 | 0 | 0 | `100%` pass |
| `tar` | `1.35` | 244 | 230 | 0 | 14 | 0 | 0 | `100%` non-skipped pass |
| `util-linux` | `2.42.4` | 365 | 208 | 1 | 149 | 7 | 0 | Batches `6A`–`6D` (`lsfd` `64/64`) closed; sole fail is `lsclocks` via upstream `commands.sh:114` (`TS_CMD_LSCLOCKS=${TS_CMD_LSCPU-...}`); standalone `lsclocks` passes `5/5` |
| `xz` | `5.8.4` | 22 | 22 | 0 | 0 | 0 | 0 | `100%` pass |
| `zstd` | `1.5.7` | 55 | 55 | 0 | 0 | 0 | 0 | `100%` pass |
