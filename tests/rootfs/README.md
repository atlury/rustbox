# Package lifecycle in a disposable boot

Use a clean Rustbox full or compact stage, a native Linux 6.12.0 kernel with Landlock and the matching test module. The provider is the separate zpk-rs package engine. This check used version 1.0.3 at commit `ec54237254993c15d4d67e40ed1711af51b37e8a` without its optional OS builder. Cargo uses the provider's own lockfile and needs its dependency cache populated. Set `ZIG` to an absolute path to Zig for cross-compiling the provider's C libraries, or supply the target C toolchain in the environment. The two tested builds used Zig 0.14.1.

Run from the Rustbox checkout with `arch` set to `aarch64` or `x86_64` and an absolute work path.

```sh
tests/rootfs/build-provider.sh ../zpk-rs "$arch" "$work/zpk"
make release install TARGET="$arch-unknown-linux-musl" DESTDIR="$work/root" \
  ZPK_BIN="$work/zpk/$arch-unknown-linux-musl/release/zpk"
python3 tests/rootfs/packages.py "$work/packages"
rustc -O --edition=2024 tests/pkgconf-boot.rs -o "$work/boot"
rustc -O --edition=2024 --target "$arch-unknown-linux-musl" -C linker=rust-lld \
  -C strip=symbols tests/pkgconf-boot.rs -o "$work/probe"
```

On Linux of the target architecture, run the following with the staged files, guest probe, fixtures and module available locally.

```sh
tests/rootfs/image.sh "$arch" "$work/root" "$work/probe" "$module" "$work/packages" "$work/image"
```

Boot the generated archive using the host driver and QEMU. The guest has no network interface and the probe runs as a one-shot service under the in-tree rust-init.

```sh
"$work/boot" --image "$arch" "$kernel" "$work/image/root.gz" "$work/boot-log"
grep RUSTBOX_ZPK_PASS "$work/boot-log/serial.log"
grep RUSTBOX_MOUNT_PASS "$work/boot-log/serial.log"
```

This exercises a new database under `/run`, two local package versions, installed payload and owner checks, removal and a final inventory check. Only the two synthetic text packages use the guest's unsigned fixture path. Transactions disable package scripts and network access. Production repository signatures, persistent storage, service hooks and recovery need separate tests. The probe, test packages and marker are absent from the staged root. Omit `ZPK_BIN` for the base tools alone.

The image builder supplies an fstab only in the guest. PID 1 mounts tmpfs with an escaped target and ordered access flags. The probe checks the kernel's live mount table, mode, writes, duplicate suppression, noauto, unmount, mount by type and a same-device bind. Do not invoke the guest probe on a running host.

For the read-only util-linux checks, run `python3 tests/rootfs/mounts.py "$root/usr/bin"` on Linux. To replay the independent option model, run `FSTAB_TRACE="$PWD/fstab.trace" cargo test --frozen -p rustbox-init-core --test order` on the target and `lean --run proofs/MountOptions.lean fstab.trace` on the proof host. The trace covers every ordered triple of 15 options. Lean proves last-setting and preservation rules for individual flags and checks the observations. It does not verify the Rust parser or Linux syscalls for all inputs.
