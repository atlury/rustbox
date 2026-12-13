# Module, initramfs and PID 1 qualification

Run from the Rustbox workspace root. Use Linux on each target for the installed commands and the init unit tests. The tested targets are aarch64-unknown-linux-musl and x86_64-unknown-linux-musl. Use fresh staging and test directories. Run each profile separately, setting WITH_OBJDUMP to 0 for compact or 1 for full.

```sh
arch=$(uname -m)
target=$arch-unknown-linux-musl
work=$(mktemp -d)
stage=$work/stage
make release install TARGET="$target" DESTDIR="$stage" WITH_OBJDUMP=1
GATE_TRACE="$work/gate" RETRY_TRACE="$work/retries" TIMER_TRACE="$work/timers" LOGGER_TRACE="$work/ranks" UNIT_TRACE="$work/units" cargo test --frozen --target "$target" -p rust-init -p rustbox-init-abi -p rustbox-init-core -- --test-threads=1
lean +leanprover/lean4:v4.36.0 --run proofs/InitGate.lean "$work/gate"
lean +leanprover/lean4:v4.36.0 --run proofs/InitOrder.lean "$work/ranks"
lean +leanprover/lean4:v4.36.0 --run proofs/InitUnits.lean "$work/units"
lean +leanprover/lean4:v4.36.0 --run proofs/InitTimer.lean "$work/timers"
lean +leanprover/lean4:v4.36.0 --run proofs/InitRetry.lean "$work/retries"
(cd proofs && java -cp "$TLA_JAR" tlc2.TLC InitSocket)
python3 tests/module-tools/installed.py "$stage/usr/bin" >"$work/modules"
lean +leanprover/lean4:v4.36.0 --run proofs/ModuleOrder.lean "$work/modules"
(cd proofs && java -cp "$TLA_JAR" tlc2.TLC ModuleOrder)
```

The unit trace covers 324 combinations. Each of the inline slot, two package files and one local file either omits the entry or defines name a or b. Each name can be enabled independently. The test checks that services and timers agree and records the effective commands in startup order. Lean selects the last eligible command per name and orders names by their first eligible occurrence. A separate filesystem regression exercises lexical file order and distinct commands for services and timers with the same name.

The Python test needs a C compiler, GNU grep and util-linux getopt. It uses data-only ELF fixtures, inspects the resulting metadata and checks dry runs. It never inserts those objects. All four installations passed 49 checks each. Linux ran 51 init applet tests, two platform tests, two core unit tests and nine core integration tests per architecture. Unix datagram pairs verify per-registration readiness, status updates and selective draining. InitOrder checks the 41,472 observed ranks for each architecture against reachability over three vertices. The separate long-chain test covers 128 producers and the default logger. InitTimer checks 100 deadline and elapsed-time pairs per architecture. The test also compares one-shot and periodic behavior for those pairs. InitRetry checks the exact 81 boundary pairs for capped exponential delays and proves the saturation rule. InitSocket checks queued arrivals, time advancement and wakeups for one listener across 87 reachable states. It abstracts kernel polling and assumes fair scheduling. The module Lean checker reads real dependency and dry-run output for a four-node diamond. TLC explored 81 distinct states of two overlapping requests with possible failures. These checks cover that graph and its model. General Rust refinement remains open.

## Kbuild

Use a disposable Linux environment with an out-of-tree Linux 6.12 build, source symlink, System.map, modules.order and built modules. The script invokes the module installation makefile directly, restricts PATH and sets DEPMOD to the staged binary. GNU Make and Bash are external. A separate reference comparison runs when host depmod is available.

```sh
bash tests/module-tools/kbuild.sh "$stage/usr/bin" "$KBUILD_OUTPUT"
```

ARM64 matched the reference for 1,309 dependency sets, 10,858 aliases, 6,275 symbol rows and 15 soft dependencies. On x86_64 all nine module paths matched modules.order. The x86_64 runner lacked a reference depmod. This exercise starts with existing kernel build outputs.

## QEMU

Use a disposable guest with a Linux 6.12.0 kernel and an uncompressed, removable in-tree module from the same build. Choose one without additional loadable dependencies. The tested pairs used crc-ccitt.ko on ARM64 and efivarfs.ko on x86_64. The kernel must support modules, unloading, gzip initramfs, serial output and Landlock. These runs used unsigned modules and logged signature warnings. They leave signature enforcement untested.

Build the static probe and assemble the image on the corresponding Linux target. The image includes a guest-only service, package fixtures and one module listed in /etc/modules. Keep these test images separate from release packages.

```sh
rustc --edition=2024 -O -C linker=rust-lld -C strip=symbols --target "$target" tests/pkgconf-boot.rs -o "$work/probe"
bash tests/module-tools/image.sh "$stage" "$work/probe" "$MODULE" >"$work/root.gz"
```

On the host with qemu-system-aarch64 or qemu-system-x86_64, use the same arch and image and an unused output directory.

```sh
rustc --edition=2024 -O tests/pkgconf-boot.rs -o "$work/boot"
"$work/boot" --image "$arch" "$KERNEL" "$work/root.gz" "$work/result"
grep '^RUSTBOX_MODULE_PASS ' "$work/result/serial.log"
grep '^RUSTBOX_BOOT_PASS ' "$work/result/serial.log"
```

The driver boots with no network or host disk. The guest confirms that /proc/1/exe resolves to the installed init and that PID 1 loaded the requested module before starting the probe. It exercises all six module commands, the build aliases and confined pkgconf queries. Both profiles passed on both architectures. The staged tarballs contain only init, sbin and usr. They need a kernel and a machine-specific configuration for deployment.

## Clean kernel through boot

On each native Linux target, start with clean Linux 6.12 sources. Use a full install in a disposable work directory and run from the Rustbox repository.

```sh
bin=$stage/usr/bin
bash tests/module-tools/guest.sh "$bin" "$src" "$work/k" >"$work/k.log" 2>&1
bash tests/module-tools/guest-products.sh "$bin" "$work/k" "$work/k.log"
```

The build takes the guest fragment through allnoconfig, builds the kernel and modules, then runs modules_install with an explicit staged depmod. PATH contains the staged commands and links to Bash (also sh), Make, GCC (also cc), as, ld, Perl and Python. Host headers, libraries, interpreters invoked by absolute path, GCC internals and the Linux build environment still matter. Linux scripts can change PATH. Full build isolation remains open. The product check rejects missing-command diagnostics, warnings and skipped indexing even if Make returned success. It checks six saved Flex/Bison commands, the installed dependency index and module path, the module bytes and the kernel build outputs.

Use tests/rootfs/image.sh with the same stage, the target probe, and the **directory** `$work/k/products/lib/modules/6.12.0` as the fourth argument. Boot `$work/k/products/kernel` with that initramfs as described in the [rootfs checks](../rootfs/README.md). Only the installed kernel directory and index files enter the image. PID 1 must load brd before the probe removes and reloads it. The five modules are brd, dummy, fat, msdos and vfat. Only the last two request fat. Require RUSTBOX_MODULE_PASS, RUSTBOX_DEPENDENCY_PASS and RUSTBOX_BOOT_PASS. Set RUSTBOX_TEST_NETWORK=1 when making the image and check RUSTBOX_GATEWAY_PASS for the dummy interface. Larger module counts above belong to separate configurations.

Run `lean --run proofs/ModuleLifetime.lean "$result/serial.log"` on the host. The guest cross-checks lsmod against /proc/modules and records the status and loaded set after each command. Lean checks the full sequence, including two busy refusals, provider retention after the final consumer leaves, explicit removal and repeated loads. The proof covers dependency closure and state preservation on failure for this three-module graph. Run TLC with proofs/ModuleLifetime.tla and its matching configuration to interleave the provider and consumer steps of two requests with one provider removal. The model assumes Linux rejects missing providers and busy removals. It allows a failed request to leave its provider loaded.

For persistent ext4 boots retain PL031 and RTC_HCTOSYS on ARM64. An earlier ARM64 build booted and powered off successfully four times but wrote zero mount and write timestamps. Offline e2fsck found five deleted inodes with zero deletion times. The cold-boot test checks both timestamps at each shutdown. Run e2fsck -fn on the offline image after the final shutdown as well.
