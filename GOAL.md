# Rustbox goal

## Part 1 — Architecture and delivery

1. Build modern, lightweight Linux tools from first principles. Use an event-driven architecture to deliver BeOS-inspired responsiveness, reliable multitasking, and a clean interface.
2. Implement all required behavior with zero gaps and zero stubs. Use `no_std` and forbid unsafe code in applets and engines. Extend that rule to dependencies and the platform runtime, subject to the exceptions below. Keep the code as small as possible while meeting these requirements.
3. Design for multithreaded execution, compact code, and high performance.
4. Support both ARM64 (AArch64) and x86_64 Linux.
5. Package applets by engine. The archive/ELF group uses one static executable, `rustbox-elf`, with command links for its qualified applets. Its command links are `ar`, `nm`, `size`, `ranlib`, `readelf`, `strip`, and `objcopy`. Install `flex` and `bison` as separate static executables. All three reuse the Linux ABI in source. Each installed executable dispatches only the operations in its own family.

Stage the current executables with `make install BIN_DIR=target/<triple>/release DESTDIR=<rootfs>`. All seven ELF commands are relative links to `rustbox-elf`.

The full installation includes a standalone `objdump`. For a smaller image, build with `--no-default-features --features elf-tools,flex,bison,sed` and stage into a clean root with `WITH_OBJDUMP=0`. Only `objdump` links the instruction decoders. Its initial profile supports `-d` and section selection with `-j`. It renders Intel syntax on x86 and the decoder’s A64 syntax on AArch64. GNU formatting, relocation annotations and the rest of the GNU objdump interface remain open.

### Allocation exception

Rustbox may use the Rust toolchain’s `alloc` crate through safe APIs such as `Vec`, `Box`, `String`, and `BTreeMap`. The exception covers their underlying `core` and `alloc` implementations and the global allocator operations needed to obtain, resize, and release memory. Identify the allocator backend and toolchain version when qualifying a shipped binary.

### Linux ABI exception for the generators, ELF tools and text tools

The standalone generators and the archive/ELF group may use a small, audited Linux platform layer for process entry, native byte arguments, descriptor and filesystem operations, privilege confinement, and exit. The generators use confined grammar I/O, `nm`, `size`, and standalone `objdump` use the same read-only ELF input interface, and `ar` uses confined archive I/O. The three rewriting commands share a pinned output directory, a cooperating directory lock and same-directory atomic rename. Thin-member reads in `ranlib` are restricted to the archive directory. Existing symlink, multiply linked, special-mode and xattr-bearing output inodes are rejected by the replacement path. Keep these ABI contracts inside the platform crates. Applet and engine code must remain `no_std` with `#![forbid(unsafe_code)]` on both architectures.

The `sed` and `grep` applets share a static executable and the existing read-only stream interface. The installer links `grep` to `sed`. Grep reads named pattern and data operands or stdin and writes only to stdout and stderr.

The sed applet may reuse the audited startup, allocator and Linux ABI on both architectures. Its streaming interface may read stdin, named input files and scripts named with `-f`, write results to stdout, and write diagnostics to stderr. The approved scope excludes in-place edits, file I/O requested by scripts, and shell execution. The applet and matching engine must both forbid unsafe code.

For Kbuild, `ar --build-root DIR` pins the build directory and uses Landlock to confine member reads to it. This permits arm64 KVM thin archives to reference sibling objects. Writes remain confined to the requested archive's directory. The default thin-archive creation mode requires incoming objects to resolve beneath that archive's directory. The archiver uses Linux procfs to obtain the path of the same descriptor from which it reads the object.

## Part 2 — Formal verification and testing

1. Specify the intended behavior and prove in Lean that every line of implementation logic conforms to it. Require complete, executable logic and proofs without placeholders.
2. Use AFL++ for differential fuzzing against reference implementations. Model concurrent behavior in TLA+ and use TLC to check for invariant violations, deadlocks, and race conditions. Run AddressSanitizer, Valgrind, and UBSan checks to detect memory errors and undefined behavior.

## Part 3 — Command families and engine selection

1. Work through the [command-family catalog](COMMAND-FAMILIES.md) one workload at a time. Start with the helpers needed to build the Linux kernel, including Flex and Bison, then glibc, GCC, and binutils, followed by everyday server, desktop, and workstation tasks. Keep the command names, arguments, and observable behavior the consuming scripts require. Bash and GNU Make are external build tools.
2. For each family, identify the operation that commands can actually share. Flex scanner generation and Bison parser generation need distinct engines. Archive search can reuse an existing decompressor and the text-search engine. Apply the packaging rule in Part 1 at these engine boundaries.
3. Evaluate maintained Rust implementations before writing a new engine. For core utilities, compare uutils and its shared `uucore` components. Search crates.io for the specific algorithm or format. Pin the candidate version and features, check its license and full dependency chain, compare behavior on real workloads, and measure installed size, peak memory, and runtime on both architectures. Adopt the smallest suitable implementation that meets Parts 1 and 2. A mature implementation can also serve as a differential test reference. [uutils](https://github.com/uutils/coreutils) · [crates.io categories](https://crates.io/categories?sort=alpha)
4. Use `rust-init` for PID 1 and service supervision and `zpk-rs` as the sole package manager. Route service and package operations through their existing interfaces. Exclude systemd, SELinux, and other package managers from the rootfs and the implementation roadmap.
5. Track support by verified workload. Record the owning engine or external provider, command aliases, tested behavior, and remaining gaps. A catalog entry is a discovery target. Count it as supported only when its actual consumer passes on both architectures.

### Flex and Bison qualification

Build the standalone test executables with `cargo build --locked --release -p rustbox-generator-abi --bins --target <triple>`. Both `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` use the static musl startup and POSIX allocator supplied by the Rust target. The qualified compiler is Rust 1.99.0. Generation requires Linux with Landlock ABI 3 or newer and seccomp filters. Each process is limited to 64 MiB of grammar input, 8 GiB of address space and 120 seconds of CPU time. Flex also limits the generated automata to 65,536 states in total.

Run `sh tests/kconfig-generators.sh LINUX_SOURCE BISON_EXE FLEX_EXE` on each target. Linux 6.12 Kconfig passed the GNU defconfig comparison and all 16 upstream tests on both. The Rustbox generators also build the Linux 6.12 device-tree compiler and module symbol-version generator. The host-tool regression checks cover nested device-tree input, byte arrays, overlays, source diagnostics, and checksums for typedef and `typeof` exports. The output-lock proof and TLC model under `proofs/` cover lock ordering. The proof assumes that every lock dependency increases in rank. Proving the generator logic also requires a specification for the supported grammar language, proofs of scanner and parser construction, and a link from those proofs to the Rust implementation and the emitted C runtime. Lean also checks stack indexing for semantic actions and the language equivalence of bounded scanner repetition. For each kernel scanner, `tests/scanner-equivalence.py CANDIDATE_C FLEX_REFERENCE_C` decodes the emitted tables and runs the Lean checker on a Flex 2.6.4 reference generated with `-8 -Cf`. The theorem establishes equal labels for explicitly declared byte rules after every finite byte string from the checked start conditions. The comparison maps the implicit default and absence of an explicit match to zero. This covers the automata. Emitted C actions, pushback and EOF handling have separate runtime tests. General generator conformance and the correspondence between the implementation and the models remain open.

Qualify a complete Linux kernel build on both x86_64 and AArch64 before advancing to glibc, GCC, binutils or other command families. Run `sh tests/kernel-build.sh LINUX_SOURCE ARCH BISON_EXE FLEX_EXE NEW_OUTPUT_DIR` with the Rustbox generators and a fresh output tree on each target. Require a linked kernel image, built modules with symbol versions, all three generated grammar pairs, and compiled device trees on AArch64. Record the kernel version, configuration, compiler and other host tools used. This gate qualifies the generators in Kbuild. Qualifying the Rust-only rootfs also requires running that build with the intended rootfs tool providers. Linux workload behavior defines acceptance. Reference tool comparisons provide differential evidence.

Linux 6.12.0 passed this gate with the generators built from `f2e04e13`. Both builds used the architecture's upstream default configuration with `OF`, `MODULES` and `MODVERSIONS` enabled. The AArch64 build also produced 1,191 device-tree blobs.

| Target | Host compiler | Make | Built modules | Kernel image SHA-256 |
| --- | --- | --- | ---: | --- |
| x86_64 | Ubuntu GCC 13.3.0 | 4.3 | 9 | `af36100d7cc1815b3d49a87e0d0cecb6d52986d9f3e61667c639be72dd6946a1` |
| AArch64 | Debian GCC 14.2.0 | 4.4.1 | 1,309 | `c93034b4d9cbe1946ad5370407b8035d59458502ce4b48fed1bed0db11e77a5b` |

The subsequent AArch64 four-applet clean Linux 6.12.0 build used Debian GCC 14.2.0 and Make 4.4.1 with Rustbox `YACC`, `LEX`, `AR`, `HOSTAR`, and `NM`. It produced 1,309 modules and 1,191 device trees. The Rust product check reproduced the entire installed `System.map` from GNU nm and the kernel's own filter. The first module in `modules.order` contained `__versions`.

| AArch64 four-applet build artifact | SHA-256 |
| --- | --- |
| Rustbox multicall | `19554b7ac708bdc531a2526c2bbebd70a8d9fde5c31845c2da5b3fc1f481744a` |
| Rustbox Flex | `61854417b5132eec3cbd94d33a7348001f36e38bb2f066a73565d106355c6c9e` |
| Rustbox Bison | `188d0e377b46b012dffd119856f2d4b89f5c92b03995207e88dff6c79cdb7d08` |
| Kernel configuration | `5f699a6290ad549db165b7fb0e4ff66a8ce9162f30b8c8882b57a813a6bbe548` |
| Kernel Image | `a0462d5323789c1ed9051396449e8bb6de2c8a9f4bd974f32a852cf2a0baad51` |

The x86_64 four-applet Linux 6.12.0 build used GCC 13.3.0 and GNU Make 4.3. It produced a bzImage and nine modules, and its complete System.map matched the GNU nm reference. These two four-applet builds used the earlier combined executable for ar and nm. The group dispatcher has separate executable-level differential tests.

| x86_64 four-applet build artifact | SHA-256 |
| --- | --- |
| Rustbox multicall | `b58fa43c1a018d8b5203cfefa8f3d6fb08e660d6e8b40675355a994e5d0b0006` |
| Rustbox Flex | `306c46c9192306dcdc20f9409e092bd57afae52f0e7f8c105fcd162681c6df08` |
| Rustbox Bison | `f563aecd943b5cf40fb0c9574d367f54dc58dcea13e5950f4c9d5706c9e10aa2` |
| Kernel configuration | `08b20a7548d8a8e01637529a8c881b0c3926ce1ead005427b86d645e99f3af70` |
| Kernel bzImage | `63c7c4bf53c77c2fa0b7d2eb80d81b2af6e696b6fb5c3ace1dcc2ad015ccd9ee` |

The Rust driver `tests/kernel-size.rs` compares Berkeley decimal output, regular archive members, and totals with GNU size on both architectures. Thin archive traversal, SysV format and alternate radices remain outside this tested profile.


### Installed engine groups

| Static ELF, bytes | x86_64 | AArch64 |
| --- | ---: | ---: |
| rustbox-elf (seven command links) | 265,376 | 237,840 |
| flex | 213,376 | 194,336 |
| bison | 229,152 | 208,256 |
| sed | 268,032 | 241,376 |
| objdump | 4,654,528 | 2,984,936 |
| Total executable bytes with objdump | 5,630,464 | 3,866,744 |
| Total executable bytes without objdump | 975,936 | 881,808 |

These totals count each stripped executable once and exclude filesystem allocation overhead. Staging both profiles from the same release produced byte-identical ELF group and generator files on both targets. The first four-command extension measured 266,464 bytes on x86_64 and 239,024 bytes on AArch64. The table includes subsequent compatibility fixes and standalone sed. The Rust driver `tests/kernel-objdump.rs` compares instruction boundaries and mnemonics on native fixtures and exercises real kernel code sections. Full generator and decoder proofs and qualification of the complete Rust rootfs remain open.

The Rust driver `tests/sed.rs` checks the twelve published regex behavior profiles, confined streaming, raw input names, a GNU differential corpus, and the Linux 6.12 `scripts/mksysmap` workload. The final x86_64 and AArch64 binaries reproduced 7,773,171-byte and 7,463,429-byte System.map fixtures respectively. The engine passed its native Rust tests, ASan and Valgrind. A time-bounded AFL++ differential run entered two queue cycles and saved no crash inputs. Lean checks the capture-register transition lemmas in `proofs/SedCapture.lean`. The corresponding TLA+ model is present, but TLC execution is still pending a usable Java runtime. This evidence does not yet constitute the required proof of every implementation line.

### Archive indexing, ELF inspection and rewriting

| Installed command | Verified workload |
| --- | --- |
| `ranlib` | GNU regular and thin archive indexes, including multiple archives and linking from the index. Existing member headers and payloads are retained during reindexing. |
| `readelf` | ELF headers, sections, symbols, program headers, dynamic tags, relocation names, and section dumps. The Linux vDSO check consumes `-rW`. |
| `strip` | Full and debug stripping, separate output and in-place replacement, executable round trips, regular archive members, and kernel EFI stub objects. |
| `objcopy` | Raw boot images using load addresses, section removal, selected-section binary output, and arm64 symbol and allocated-section prefixing. The kernel's own arm64 `relacheck` accepted the rewritten early-boot object. |

Linux 6.12 `make all` passed on both hosts using private copies of the previously compiled trees. Kbuild reran rules with the new tool paths. The command records identify Rustbox Flex, Bison, ar, nm, readelf, strip and objcopy. GNU supplied the compiler, linker and objdump for these runs. Ranlib was qualified separately against GNU and the linker. The Rust product verifier compared the full System.map against GNU nm on both targets.

| Target | Products | rustbox-elf SHA-256 | Kernel image SHA-256 |
| --- | --- | --- | --- |
| x86_64 | bzImage, 9 modules | `7dd1736e02c7a96ab4069943954b43a2f897ebdd86228e7e546b0b5fd6864129` | `547e10ab9037e2554892bd74e3c0f4bc1926d79ce1b184829d115978f3cbe914` |
| AArch64 | Image, 1,309 modules, 1,191 DTBs | `5d7c70a903727e19fc6e00a960196c379696c9f439fae571a9bc9229e50fadd5` | `bd9984e60d7f2d8044e9263dd405a1afdaf427368ecada891b3753889fe10b13` |

Run `tests/kernel-elf-tools.rs` with the installed bin directory and a built kernel tree. It compares boot-image extraction byte for byte with GNU on the same inputs, checks malformed files, thin-member confinement, and races two in-place section removals. Run `tests/kernel-products.rs SOURCE OUTPUT BIN_DIR GNU_NM --elf-tools` after Kbuild to check command provenance and final products.

The final staged packages passed the four-applet ELF comparison on both Linux architectures. Each package also passed the five Flex and fifteen Bison compatibility cases in `tests/generator-compat.rs` and the fixture and kernel-object disassembly checks in `tests/kernel-objdump.rs`.

The subsequent ELF revision passed unprivileged differential checks on both architectures. The Rust tests cover absolute thin archives, build-root sibling moves, section names in extended-index symbols and relocations, GNU OS/ABI headers, command help and version, removal of archive indexes during full stripping, and native AArch64 mapping-symbol prefixing. Fault injection covered unsupported xattrs, permission errors and nonempty xattr lists. GNU and Rustbox both rejected in-place writes to read-only destinations as an unprivileged owner. The revised archiver reconstructed 710 x86_64 and 962 AArch64 Kbuild archives under the pinned build root. These tests reused the kernel products identified above.

Lean checked section rank ordering and raw image offset bounds. TLC checked exclusive locking and complete publication across 173 distinct states in the three-writer model. A 45-second x86_64 AFL++ campaign on the instrumented Rust ELF transformation and archive indexing paths exercised 521 edges in 108 executions and saved zero crashes or hangs. AddressSanitizer and Valgrind ran on the pure Rust engine via the GNU differential harness. The installed Valgrind lacks the Landlock syscall needed to run the sandboxed CLI. An ASan/UBSan-instrumented Linux object was stripped, linked, rewritten and executed successfully. These checks leave full implementation proofs and broader binutils compatibility open. Examples beyond the kernel profile include DWARF decoding, writing alternate ELF machine formats, and stripping unneeded symbols selectively.

[ELF applet tests](tests/kernel-elf-tools.rs) · [Differential harness](tests/elf-diff.rs) · [Layout proof](proofs/ElfLayout.lean) · [Publication model](proofs/ElfPublish.tla)
