# Rustbox goal

## Part 1 — Architecture and delivery

1. Build modern, lightweight Linux tools from first principles. Use an event-driven architecture to deliver BeOS-inspired responsiveness, reliable multitasking, and a clean interface.
2. Implement all required behavior with zero gaps and zero stubs. Use `no_std` and forbid unsafe code in applets and engines. Extend that rule to dependencies and the platform runtime, subject to the exceptions below. Keep the code as small as possible while meeting these requirements.
3. Design for multithreaded execution, compact code, and high performance.
4. Support both ARM64 (AArch64) and x86_64 Linux.
5. Package applets by engine. The archive/ELF group uses one static executable, `rustbox-elf`, with command links for its qualified applets. Its command links are `ar`, `nm`, `size`, `ranlib`, `readelf`, `strip`, `objcopy`, and `strings`. Install `flex` and `bison` as separate static executables. All three reuse the Linux ABI in source. Each installed executable dispatches only the operations in its own family. The standalone batch calculator uses its own decimal engine.

Build and stage both workspace packages into fresh directories from the repository root. Replace `aarch64` with `x86_64` for the other target. Each target needs its Rust musl standard library.

```sh
make release install TARGET=aarch64-unknown-linux-musl DESTDIR="$PWD/target/full-arm"
make release install TARGET=aarch64-unknown-linux-musl DESTDIR="$PWD/target/compact-arm" WITH_OBJDUMP=0
```

To stage prebuilt files use `make install BIN_DIR=target/<triple>/release DESTDIR=<rootfs>` with the matching `WITH_OBJDUMP` setting. All eight ELF commands are relative links to `rustbox-elf`.

The `strings` link reads C-locale printable runs from stdin or named inputs through the confined stream interface. The default scans all bytes. The `-d` path shares the ELF section reader for initialized allocated sections. The tested options cover minimum length, decimal/octal/hexadecimal offsets and file prefixes. The Rust driver `tests/strings.rs` compares both the installed link and `rustbox-elf strings` with GNU strings on each architecture. With VMLINUX set to a linked kernel, the driver also compares the complete raw and allocated-section output with GNU. Both modes matched on a 52,395,592-byte x86_64 kernel and a 154,833,840-byte AArch64 kernel. Wide-character encodings and Unicode rendering remain outside this profile.

The full installation includes a standalone `objdump`. The compact profile omits that executable. Only `objdump` links the instruction decoders. Its initial profile supports `-d` and section selection with `-j`. It renders Intel syntax on x86 and the decoder’s A64 syntax on AArch64. GNU formatting, relocation annotations and the rest of the GNU objdump interface remain open.

### PID 1 and kernel modules

[The complete rust-init import](applets/rust-init/UPSTREAM.md) builds as a standalone static executable in both profiles. In a staged root, `/init` and `/sbin/init` resolve to `/usr/bin/rust-init`. The source includes the upstream service examples and image scripts. The installer leaves selection of machine-specific services and configuration to the image builder. The maintained PID 1 applet forbids unsafe code. Linux bindings and child setup now live in [rustbox-init-abi](crates/rustbox-init-abi). The [no_std core](engines/init/src/lib.rs) parses configurations, service arguments and durations, decodes child status and computes logger runlevels. Removing `std` from PID 1 and its platform crate remains open.

Each architecture passed 53 init, platform and engine tests. [InitOrder](proofs/InitOrder.lean) compares observed logger assignments for all 13,824 three-service combinations of destinations, initial ranks and disabled flags against a path-based specification. Its theorems cover preservation of disabled ranks and absence of delays in the specification. The production algorithm also passed a 129-service chain. A general refinement proof remains open.

The [module commands](applets/archive/src/kmod.rs) share the existing ELF and compression engines. Metadata reads accept .ko, .ko.gz, .ko.xz and .ko.zst with a 128 MiB decoded limit. `depmod` writes UTF-8 text indexes for dependencies, aliases, symbols and soft dependencies. Each file is published atomically. There is no transaction across files. Existing binary indexes block regeneration. Use a tree with text indexes or a fresh tree for Rustbox. `modprobe` loads by explicit name with hard dependencies and recognizes built-ins. Modalias lookup, soft dependency execution, modprobe.d and binary index reading remain open. Loading compressed objects requires kernel support.

[Linux 6.12.0 qualification](tests/module-tools/README.md) covers the kernel module installation recipe and four QEMU boots. On ARM64 all 1,309 dependency sets matched the reference, along with 10,858 aliases, 6,275 symbols and 15 soft dependencies. The x86_64 build installed nine modules and matched the expected file list. Both profiles booted on both targets. PID 1 indexed the tree and loaded an unsigned in-tree module from `/etc/modules` before launching the test service. The service exercised removal and reinsertion. Signature enforcement remains untested.

### Archives and compression

The three engines share byte-oriented streaming I/O. [Compression](engines/compression/src/lib.rs) uses compcol 0.8.3, the alloc-only zrip codecs, and Linux legacy LZ4 framing. [Tar](engines/tar/src/lib.rs) uses ferrotape 0.1.1 for decoding and ustar/PAX headers with a GNU writer for long names and links. [CPIO](engines/cpio/src/lib.rs) reads newc and crc, writes newc and preserves Unix filename bytes. The [command layer](applets/archive/src) reuses the Linux Files interface, including pinned extraction directories, deferred symlinks and same-directory publication for regular files.

Both profiles install one executable, `rustbox-archive`. All 27 command names link directly to it. The `rustbox-compress` dispatcher accepts every command below. The `rustbox-kmod` and `kmod` links select module commands only.

| Family | Installed commands |
| --- | --- |
| Archives | tar, cpio |
| Initramfs | mkinitramfs, lsinitramfs, unmkinitramfs |
| Kernel modules | depmod, modinfo, lsmod, insmod, modprobe, rmmod |
| Compression | gzip, gunzip, zcat, bzip2, bunzip2, bzcat, xz, unxz, xzcat, lz4, lz4c, unlz4, lz4cat, zstd, unzstd, zstdcat |

To build just this executable use `cargo build --release -p rustbox-generator-abi --no-default-features --features archive --target <triple>`. The `compress` feature also enables `archive`. The combined executable measures 936,088 bytes on AArch64 and 1,108,544 bytes on x86_64.

- `mkinitramfs [-c none|gzip|xz|lz4|zstd] [--console] [-o IMAGE] ROOT` archives an explicit staged root. Gzip is the default. The console option requires a dev directory without a console entry. `lsinitramfs [-l] IMAGE` and `unmkinitramfs IMAGE EXISTING_DIR` accept an uncompressed early archive followed by a compressed archive. Extraction refuses device nodes, including the synthesized console.

- Compression defaults to one thread. `-T2` through `-T8` enable ordered batches of independent 1 MiB frames on all five standard formats. `-T0` uses up to four workers. Legacy LZ4 and decoding are serial. Only the [platform binding](crates/rustbox-sys/src/workers.rs) handles pthread pointers. The applets, three engines and selected codec sources pass the unsafe-code prohibition.
- XZ defaults to CRC32 and a 256 KiB dictionary and supports `--x86` and `--arm64` branch filters. Zstandard writes checksums by default and accepts `--no-check`. `-D FILE` accepts a trained or raw dictionary up to 8 MiB. Dictionary encoding supports levels 0–4. Levels 5–22 use compcol without dictionaries.
- `lz4c` is a link to the archive executable for Linux 6.12. `lz4cat`, test mode and `-m` accept multiple inputs. Decompression treats two names ending in `.lz4` as inputs even with `-f`. Use `-o` for an explicit output. The legacy decoder accepts successive legacy frames.
- CPIO supports pass-through copying, absolute source operands and concatenated uncompressed newc or crc archives. Each trailer separates inode groups. Creation collects up to one million names totaling 64 MiB before pinning inputs and streams data on the last name of each hardlink group. Selective reading accepts either payload order and limits pending skipped payloads to 64 MiB. Extraction remains relative to the chosen destination. Mixed compression formats within one initramfs stream remain outside this profile.
- GNU tar, ustar and PAX share the same filesystem layer with newc. Extraction publishes each completed regular member independently. A later failure can leave earlier members in place. The limits are one million entries and 64 GiB of regular file data for filesystem extraction. The profile supports one tar working directory, permission bits and optional timestamps. Ownership restoration, special-file extraction, ACLs and extended attributes remain open.

[Installed tests](tests/archive-codecs/README.md) passed 186 command checks per ARM64 profile and 184 per x86_64 profile. Both profiles on both targets extracted GMP 6.3.0, matched all 2,343 member names and produced the same 29 externally decoded samples. Before the dispatcher consolidation, Linux 6.12.0 produced ARM64 `Image.gz` and x86_64 `bzImage` with an identical Rustbox newc and gzip initramfs. The builds used minimal 64-bit configurations, a restricted PATH and host compiler, assembler, linker, shell and Make. The later boot tests above use the integrated PID 1. Fully isolated self-hosting remains open.

[Regression checks](tests/repair-contracts.py) passed 87 command invocations per installation as root. [Lean](proofs/ArchiveLinks.lean) independently checked all 15 nonempty name selections for two payload orders, with the same inode number reused across two newc segments. Both Linux 6.12 builds generated byte-identical LZ4 initramfs data through Kbuild's `usr/` target and recovered the marker through Rustbox. This run used the full profile with a restricted PATH and external bootstrap tools.

[Lean](proofs/Archive.lean) checks 16 observed offsets per install. The [release MIR translator](tests/archive-codecs/refine.py) verifies five functions against [separate specifications](proofs/ArchiveSpec.lean) on both targets. The [publication](proofs/ArchivePublish.tla) and [worker](proofs/ArchiveWorkers.tla) models passed TLC over 226 and 53 distinct states. Linux checked, ASan and MSan engine tests passed on both targets. Valgrind reported zero errors and zero bytes in use at exit on x86_64. UBSan and gcov cover the independent C consumer. Full implementation refinement, general concurrency proofs and rr replay remain open. The x86_64 virtual CPU was unsupported by the available rr recorder.

### Build-tool qualification

The [Linux regressions](tests/repair-contracts.py) cover copying and installing from `/dev/null`, reading `/dev/urandom` with dd, tee and M4 output to `/dev/stderr`, explicit inherited `/dev/fd/N` pipes with comm, ownership changes, `ln -L`, find at midnight and across mounts, and sort output preservation. Execution wrappers retain caller capabilities subject to Linux exec rules and `no_new_privs`. Chroot keeps its separate descriptor and capability limits. Direct ownership and signal operations keep only the relevant subset. The fallback for missing `fchmodat2` uses an open regular file or directory and still needs a Linux 6.1 run.

Both frozen release profiles use local Cargo paths. Counts include the stripped regular executables in `usr/bin` once each. Symlinks, package data and host compiler tools add no bytes to this measurement.

| Linux target | Compact, 15 executables | Full, 16 executables |
| --- | ---: | ---: |
| AArch64 | 6,122,864 | 9,128,936 |
| x86_64 | 7,050,864 | 11,729,104 |

The compact install has 181 entries in `usr/bin`. The full install has 182. These totals include `rust-init` at 813,904 bytes on ARM64 and 934,864 on x86_64. The [engine catalog](engines/CATALOG.md) records the shared implementations. The additional command profiles below have bounded coverage.

| Installed links | Tested behavior and limits |
| --- | --- |
| `egrep`, `fgrep`, `gawk`, `ginstall` | Reuse grep extended and fixed modes, the existing AWK language and install. The gawk name does not imply all GNU extensions. |
| `getopt` | The archived parser runs under rustbox-env. Six comparisons cover quoting, optional arguments, long options, the test exit status and legacy invocation. |
| `cmp` | Streaming byte comparisons with quiet, list, skip and length options. |
| `diff`, `sdiff`, `diff3` | Normal and unified text changes, Kbuild ignore patterns, side-by-side display, three-way reports and merges. Text comparisons accept at most 16 MiB and 262,144 lines per input. Directory diff and interactive merge remain outside this profile. |
| `patch` | Single existing file, unified format, dry run, reversal, stdout or same-directory atomic publication. An inferred destination must be a leaf. Supply the target explicitly for subdirectories. Creation, deletion, multifile patches and fuzzy context matching remain unsupported. |
| `find`, `xargs` | Byte paths, predicates, traversal, print actions, deletion, subprocess execution, argument grouping, NUL input, bounded parallelism and child exit outcomes. Descendant lookup stays beneath a pinned root. Find crosses mounts by default and honors `-xdev`. The read-only listing policy applies to searches without process, deletion or file-output actions. The action paths and the index writer have separate access needs. |
| `locate`, `updatedb` | GNU LOCATE02 byte records and C-locale matching. Use `updatedb -U /absolute/root -o /path/to/index` and `locate -d /path/to/index PATTERN`. Updates require explicit local roots, publish a private file and limit the encoded database to 128 MiB. Other database formats remain unsupported. |
| `file` | Build-focused ELF, archives, Linux images and DTB classification. This implementation has a signature table and bounded probes. It does not interpret the libmagic database. |

On **each** Linux target, [build-tools.py](tests/build-tools.py) passed 255 checks, including 32 generated changes applied by both GNU and Rustbox patch. [kernel-diff.py](tests/kernel-diff.py) passed 48 additional comparisons. [locate.py](tests/locate.py) compared the index byte for byte with GNU findutils 4.10.0 `frcode`, verified 28 queries across the two writers and exercised pruning, invalid input and preservation on update failure. The [file coverage check](tests/file-coverage.py) separately measured **10/83** exact descriptions on the file 5.48 fixtures on each target. It returns failure until all descriptions match. The archived hybrid evidence applies to a different build. Full GNU findutils compatibility remains unverified.

Run the Python checks with the installed bin directory as their first argument. The coverage check also takes the upstream `tests` directory. To create the portable locate oracle, run `python3 tests/locate.py --oracle PATH_TO_BUILT_GNU_LOCATE_DIRECTORY >oracle.json`, then pass `oracle.json` as the second argument on Linux. The oracle directory must contain both GNU `locate` and `frcode`.

The [kernel driver](tests/kernel-awk.rs) supports `SOURCE FRESH_OUTPUT BIN_DIR --prepare` and `SOURCE FRESH_OUTPUT BIN_DIR --vmlinux`. Its restricted PATH contains the staged installation and explicit Bash, sh, Make, cc, gcc, as and ld links. Linux 6.12.0 completed default configuration, preparation and scripts on both targets. AArch64 also linked an `allnoconfig` kernel and passed the ELF machine check. Absolute host paths, libraries and bootstrap tools remain available. Boot, full rootfs isolation and self-hosting remain open.

The [contract harness](tests/build-contracts.sh) produces a trace for `lean --run proofs/BuildContracts.lean TRACE`. Both profiles on both architectures passed all 185 rows per trace. The harness compares the effective capabilities reported by the same host reader directly and through `env`, `nice`, `nohup` and `timeout`, via both command links and the dispatcher. The test used a nonzero caller mask. Lean rejected the pre-fix trace for `nice`. [Destination](proofs/Destination.tla) models shared-target publication. [Locate](proofs/Locate.lean) proves prefix reconstruction, invalid-prefix rejection and signed-delta arithmetic. [Xargs](proofs/Xargs.tla) models four jobs and two workers, including fatal completion while a peer runs. TLC checked 672 and 155 distinct states respectively. These results cover the stated models. Full Rust refinement and instrumentation qualification remain open.

### Standalone M4

The compact and full profiles install the same static `m4` executable. It occupies 279,552 bytes on AArch64 and 314,880 bytes on x86_64. Use `cargo build -p rustbox-generator-abi --bin m4 --release --frozen --no-default-features --features m4 --target <triple>` for the standalone build.

M4 applies ordered definitions, supports tracing and GNU V1 frozen states, and runs `syscmd` and `esyscmd` through external `/bin/sh`. Use trusted build inputs. Macros can run commands and write files with the caller’s privileges. The shared process startup preserves inherited descriptors and limits. A closed stdout stays unwritable on that startup path.

With `-i` or `--interactive`, M4 ignores SIGINT, reads stdin, named files and includes on demand, and flushes output between tokens. An incomplete token can require further input. A refill retains outstanding lookahead. Diversions and `m4wrap` retain their normal deferred behavior. Batch inputs and captured command outputs have a 128 MiB limit each. Expanded text, lookahead and diversions also consume memory. Full option parity and unbounded recursion remain outside this profile.

The following checks passed on both targets with Rust 1.99.0 and the static musl allocator.

| Driver | Result |
| --- | --- |
| [m4-gnu.sh](tests/m4-gnu.sh) | All 242 numbered GNU M4 1.4.21 examples passed with zero skips, including seven `changeword` checks. The separate stack-overflow script is outside this count. |
| [m4.py](tests/m4.py) | 142 GNU comparisons plus debug-file append, bidirectional freeze/reload, malformed state, temporary file mode and nesting checks. For `syscmd` exit 127 the reference can add a libc-specific diagnostic. The test requires the GNU failure line and the exact exit result. |
| [m4-autoconf.sh](tests/m4-autoconf.sh) | Autoconf 2.73 frozen-state expansion matched 121,138 bytes of output and 98 bytes of traces. The external Autoconf driver used Rustbox M4 to generate a working configure script that checked a compiler, headers and `memmove`. |
| [m4-interactive.py](tests/m4-interactive.py) | Both option spellings returned output before stdin closed, survived SIGINT and handled multiline arguments, diversions, includes, deferred output and EOF errors. A named file and an include forced quotes, comments and an identifier across 8 KiB boundaries. |
| [m4-gmp.sh](tests/m4-gmp.sh) | GMP 6.3.0 built the static C library with external GCC and Make. All selected assembly expansions matched GNU byte for byte on AArch64 (40) and x86_64 (65). The upstream suite passed 178 of 178 on x86_64. AArch64 passed 177 with one upstream skip. GMP skips `t-addaddmul` when the native `mpn_addaddmul_1msb0` routine is unavailable. |
| [m4-eval.sh](tests/m4-eval.sh) | M4 and GNU emitted identical C for 1,296 operator combinations. GCC evaluated them independently using volatile operands under UBSan. gcov recorded all 1,302 executable lines of the C consumer. |

On Linux pass the installed bin directory to each driver. The GNU driver also needs the unpacked M4 source tree. The Autoconf driver takes the Autoconf data directory containing `autoconf/autoconf.m4f` and `m4sugar/`. Run the GMP driver inside a fresh unpacked GMP tree. Use a separate GNU `/usr/bin/m4` as the reference.

Capture `python3 tests/m4.py BIN_DIR >m4.trace` and run `lean --run proofs/M4.lean m4.trace`. The [Lean specification](proofs/M4.lean) checks 90 rows per architecture and proves properties of child status, empty-match replacement and diversion order. TLC explored 65 states of [M4Capture](proofs/M4Capture.tla) with a finite child writer and a possible parent read failure. [M4Interactive](proofs/M4Interactive.tla) checked 80 states for a writer that waits for each response before continuing. The model checks byte conservation, output order, progress and the availability of a non-error transition with partial delimiters and short reads.

Run `python3 tests/m4-mir.py GNU_M4_SOURCE` with Rust 1.99.0, the two musl targets, GNU M4 1.4.21 sources and Lean 4.36.0. The [translator](tests/m4-mir.py) extracts release MIR for seven functions per architecture. Lean checks identifier predicates, three flags for each of 45 GNU builtins, precedence for 29 token variants and the bulk line counter against a byte-wise specification when the cursor plus input length fits in 64 bits. Replaying the old bare `changeword` behavior in a temporary MIR copy must fail. The [proofs](proofs/M4Refinement.lean) also cover splitting line updates and an abstract finite refill algorithm. This check trusts rustc, the restricted Python reader, enum numbering and modeled library operations. The parser, expansion loop, I/O and remaining functions still lack end-to-end refinement.

For instrumented builds, install Rust 1.99.0 with rust-src and both Linux GNU targets. Run `RUSTC_BOOTSTRAP=1 sh tests/m4-instrument.sh aarch64 x86_64` with the build-std dependencies cached. On each Linux target run `M4_SUITE=GNU_M4_SOURCE M4_TRACE=m4.trace sh tests/m4-sanitize.sh target/qualify/san/ARCH/MODE` for `checked`, `address` and `memory`. The test archives link against glibc. Each mode passed the differential, interactive and numbered GNU tests with overflow and Rust UB checks enabled. The [MSan launcher](tests/m4-msan.py) retries only the exact pre-main shadow-memory startup diagnostic and counts retries. An x86_64 Valgrind 3.22 interactive probe reported zero errors, zero lost bytes and 32 reachable bytes. Rust 1.99.0 does not accept `-Zsanitizer=undefined`. UBSan and gcov results here apply only to the generated C consumer. The shipped static musl executables were tested separately.

### Allocation exception

Rustbox may use the Rust toolchain’s `alloc` crate through safe APIs such as `Vec`, `Box`, `String`, and `BTreeMap`. The exception covers their underlying `core` and `alloc` implementations and the global allocator operations needed to obtain, resize, and release memory. Identify the allocator backend and toolchain version when qualifying a shipped binary.

### Linux ABI exceptions for installed tools

The standalone generators and the archive/ELF group may use a small, audited Linux platform layer for process entry, native byte arguments, descriptor and filesystem operations, privilege confinement, and exit. The generators use confined grammar I/O, `nm`, `size`, and standalone `objdump` use the same read-only ELF input interface, and `ar` uses confined archive I/O. The three rewriting commands share a pinned output directory, a cooperating directory lock and same-directory atomic rename. Thin-member reads in `ranlib` are restricted to the archive directory. Existing symlink, multiply linked, special-mode and xattr-bearing output inodes are rejected by the replacement path. Keep these ABI contracts inside the platform crates. Applet and engine code must remain `no_std` with `#![forbid(unsafe_code)]` on both architectures.

The filesystem group’s `basename` and `dirname` may use startup, allocation, native byte arguments, confined stdout/stderr and exit. Both operate lexically. The text group’s `cat` may also read stdin and explicitly named operands through the existing confined stream reader and compare input/output inode identity. The same read-only stream interface is authorized individually for `head`, `tail`, `cut`, `tr`, `wc`, `sort`, `uniq`, `comm`, `join`, `paste`, `tsort` and `od`. Sort can publish an explicitly named regular output through the shared atomic rewrite helper. It may spill to a single pinned scratch directory, with anonymous memory files as a fallback when the filesystem lacks O_TMPFILE. It pre-opens two anonymous, unlinkable files and restricts positioned I/O to those descriptors. Last close removes them, including on process termination. `stat`, `readlink` and `realpath` may inspect explicitly named paths and resolve their symlinks with metadata-only access.

Coreutils commands may use operand-confined creation, overwrite, removal, ownership, mode, ACL and xattr operations according to each command’s purpose. Process queries, sleep and executing an explicit command via `env` use the caller’s privileges. Date access is read-only. `dd` operates on regular files and streams. Checksum and encoding tools may read explicit inputs and stdin and write to stdout and stderr. Check-file member lookups must resolve to regular files beneath the pinned invocation directory. See the [source and packaging inventory](engines/coreutils-sources.tsv) for implementation state.

The installer links `grep` to the shared sed/grep executable. Both applets read named inputs or stdin. With `grep -r`, directory operands are pinned read-only search roots. An omitted operand pins the current directory. Descendant lookups stay on the pinned mount, skip symlinks and special files, and open verified regular inodes. Results and diagnostics go to stdout and stderr.

Standalone AWK may reuse the startup, allocator and confined stream ABI for named scripts, input operands, stdin, stdout and stderr. With an explicit `--build-root DIR`, AWK may also read regular files resolved beneath that pinned directory for script-directed `getline`. Shell execution and script-directed filesystem writes stay outside this grant.

Standalone `bc` may reuse the same Linux startup, allocator and confined stream interface on both architectures. It reads program text from explicitly named inputs and stdin. The program and its `read()` builtin share the stdin cursor. Its only outputs are stdout and stderr. This reuses the existing syscall permissions.

Standalone `pkgconf` and the `pkg-config` link may reuse Linux startup, allocation and confined metadata reads. They pin the selected search directories, inspect each inode before reading a regular `.pc` file, and may enumerate immediate entries for listing and virtual providers. Seccomp restricts directory enumeration to the pinned descriptors. Search-only directories support named lookups. In addition to supported `PKG_CONFIG_*` settings, the resolver may read `LIBRARY_PATH`, `CPATH`, `C_INCLUDE_PATH` and `CPLUS_INCLUDE_PATH` for flag filtering, and `DESTDIR` for sysroot comparison.

The caller may name a personality file and an audit log. Personality reads stay beneath the selected parent and are capped at 1 MiB. The audit writer opens a new file exclusively with mode 0600 or pins an existing singly linked regular file, locks it before truncation, and writes at most 16 MiB through that descriptor. The write filter allows stdout, stderr and the optional log descriptor. Package metadata cannot choose the log destination.

The sed applet may reuse the audited startup, allocator and Linux ABI on both architectures. Its streaming interface may read stdin, named input files and scripts named with `-f`, write results to stdout, and write diagnostics to stderr. With `-i[SUFFIX]`, the coordinator pins the operand parents and confines publication with Landlock. For each edit it locks the directory, verifies a singly linked regular source, and creates a private temporary file. A child runs the script under Landlock and seccomp. Only a completed edit can replace the source by same-directory rename. Optional same-directory backups retain the original inode. The grant excludes script-directed filesystem access and shell execution. The applet and matching engine must both forbid unsafe code.

For Kbuild, `ar --build-root DIR` pins the build directory and uses Landlock to confine member reads to it. This permits arm64 KVM thin archives to reference sibling objects. Writes remain confined to the requested archive's directory. The default thin-archive creation mode requires incoming objects to resolve beneath that archive's directory. The archiver uses Linux procfs to obtain the path of the same descriptor from which it reads the object.

## Part 2 — Formal verification and testing

1. Specify the intended behavior and prove in Lean that every line of implementation logic conforms to it. Require complete, executable logic and proofs without placeholders.
2. Use AFL++ for differential fuzzing against reference implementations. Model concurrent behavior in TLA+ and use TLC to check for invariant violations, deadlocks, and race conditions. Run AddressSanitizer, Valgrind, and UBSan checks to detect memory errors and undefined behavior.

## Part 3 — Command families and engine selection

1. Work through the [command-family catalog](COMMAND-FAMILIES.md) one workload at a time. Start with the helpers needed to build the Linux kernel, including Flex and Bison, then glibc, GCC, and binutils, followed by everyday server, desktop, and workstation tasks. Keep the command names, arguments, and observable behavior the consuming scripts require. Bash and GNU Make are external build tools.
2. For each family, identify the operation that commands can actually share. Flex scanner generation and Bison parser generation need distinct engines. Archive search can reuse an existing decompressor and the text-search engine. Apply the packaging rule in Part 1 at these engine boundaries.
3. For each missing operation, first evaluate upstream Rust crates, including engines Rustbox already uses. For core utilities, include uutils and its shared `uucore` components. Pin the version and features, check the license and dependency chain, and test the commands and options the target workloads actually invoke. Among candidates that meet Parts 1 and 2 and fit the applet’s Linux permissions, prefer the widest verified workload coverage. Where coverage is equal, prefer the smaller installed footprint and compare peak memory and runtime on both architectures. For remaining gaps, reuse the relevant implementation and regression cases from `backup/` through the current engine and ABI. Write new logic only for behavior still missing. Record the comparison in the [engine catalog](engines/CATALOG.md). [uutils](https://github.com/uutils/coreutils) · [crates.io categories](https://crates.io/categories?sort=alpha)
   Maintain adopted crate sources directly in `engines/` or the appropriate platform directory. Use local Cargo path dependencies throughout the release graph, retain license notices, and apply Rustbox fixes to those source files. The release workspace must build with an empty Cargo cache and `--frozen`.
4. Use `rust-init` for PID 1 and service supervision and `zpk-rs` as the sole package manager. Route service and package operations through their existing interfaces. Exclude systemd, SELinux, and other package managers from the rootfs and the implementation roadmap.
5. Track support by verified workload. Record the owning engine or external provider, command aliases, tested behavior, and remaining gaps. A catalog entry is a discovery target. Count it as supported only when its actual consumer passes on both architectures.

### Remaining milestones

1. Qualify a fresh kernel build through module installation and boot with one staged tool set. Run glibc, binutils and GCC release builds under a restricted PATH on both architectures. Record external bootstrap tools and close observed gaps, including locking, executable lookup and multi-file patch handling where required.
2. Build a persistent rootfs around rust-init and zpk-rs. Qualify mount and storage tools, procfs and sysfs tools, service startup, shutdown and recovery. Verify package installation and upgrades in a disposable guest.
3. Qualify networking, DNS and source fetching before interactive administration and GUI work. Track performance, binary size, independent specifications, implementation refinement and failure tests at each step.

### Core build, filesystem and text primitives

Implement in kernel-build order and qualify each installed command on AArch64 and x86_64. Then exercise the glibc, GCC and binutils workloads. Each entry point receives its own operation-specific confinement, including when it shares a binary. The [command inventory](engines/coreutils-sources.tsv) identifies each local implementation and installed dispatcher.

| Binary | Installed command names |
| --- | --- |
| `rustbox-fs` | `attr basename chacl chgrp chmod chown cp df dir dircolors dirname du getfacl getfattr ginstall install link ln ls mkdir mkfifo mknod mktemp mv pathchk pwd readlink realpath rm rmdir setfacl setfattr shred stat sync touch truncate unlink vdir` |
| `rustbox-text` | `cat comm csplit cut dd echo expand factor fmt fold head join nl numfmt od paste pr printf ptx seq shuf sort split tac tail tee tr tsort unexpand uniq wc yes` |
| `rustbox-env` | `[ arch chroot date env expr false file find getopt groups hostid hostname id kill locate logname nice nohup nproc pinky printenv sleep stty test timeout true tty uname updatedb uptime users who whoami xargs` |
| `rustbox-hash` | `b2sum cksum md5sum sha1sum sha224sum sha256sum sha384sum sha512sum sum` |
| `rustbox-encode` | `base32 base64 basenc` |

The default install includes every implemented in-scope Coreutils command. Linux, glibc, GCC, binutils, Bash and Make determine implementation priority. The project excludes stdbuf and libstdbuf.so.

The remaining Coreutils applets may use their narrowly scoped Linux operations, including signals and child supervision, niceness, terminal settings, sync, hostname changes, device nodes and chroot. Each operation must respect the caller’s privileges.

Evaluate upstream engines first and maintain selected code locally. For this batch, the uutils cat manifest includes its own filesystem, signal, CLI and localization dependencies. The archived raw-byte path and cat algorithms fit the existing ABI directly. Reuse the archived option conventions, then compare each new command’s actual stdout, status and filesystem effects with its reference. Bring in `mode.rs` for symbolic modes, `quote.rs` for quoting, and `acl_xattr.rs` and the relevant parts of `safe_fs.rs` when an operation needs them. The storage-signature reader `blkid_superblocks.rs` belongs with a future block-device consumer. [uutils cat manifest](https://github.com/uutils/coreutils/blob/main/src/uu/cat/Cargo.toml)

This batch uses native byte arguments and C-locale output. The stream policy accepts named regular files, FIFOs, the null device and stdin. `cat` conservatively rejects any regular input sharing stdout’s inode. Localized diagnostics, environment-selected quoting and option ordering are outside this initial profile. The Rust differential driver is `tests/build-primitives.rs`. Run it with the staged bin directory on Linux. The initial text profile includes line/byte/NUL record selection, field operations, byte-set translation, sorted joins and comparisons, word counts, topological ordering and integer/character dumps. Sort supports C-locale lexical, numeric and version keys, stable and unique modes, order checking, merging presorted files with `-m`, named output with `-o` and multi-pass external sorting. Tail-follow mode, floating-point `od` formats, full GNU option parity and UTF-8 locale handling are pending. On binary input `wc -w` uses POSIX C-locale whitespace. GNU 9.4 and 9.7 differ on some nonprinting bytes. For a trailing newline inside a NUL-delimited record, join follows GNU 9.7’s treatment of blank fields. `comm - -` interleaves a single stdin stream with one owner for the descriptor. Filesystem comparisons cover dangling links, missing components, logical and physical resolution, relative paths, Unix permission bits, timestamps, device numbers and filesystem IDs. Stat’s default output uses numeric identities and UTC. Account-name lookup and localized display are outside the metadata-only grant. The archived path model covers suffix and directory invariants. Whole-applet proofs and complete kernel rebuilds with these links remain release work.

On Linux, 469 GNU coreutils 9.12 comparisons passed on each architecture. Each comparison ran the installed link and the group dispatcher. The Rust confinement test in `tests/primitive-confinement.rs` also checked that metadata commands could resolve a link while file-content reads, directory listing and mutation failed. For sort it checked both scratch descriptors and confirmed that the scratch directory was empty on exit. In the initial 18-command build, the stripped AArch64 binaries measured 131,384 bytes for `rustbox-fs` and 204,808 for `rustbox-text`. The x86_64 sizes were 140,736 and 223,872 bytes respectively.

The additional Rust executable suite in `tests/ported-primitives.rs` passed 194 comparisons against GNU 9.12 on each architecture. The cases include encoded input across buffer boundaries, malformed encoded input, checksum generation and verification, transfer results, and a sparse file of 128 MiB plus one byte through both the CRC and MD5 paths. SHA-1, SHA-3, SM3 and BLAKE2b now stream input. The [digest comparisons](tests/hash-stream.py) cover block boundaries and 128 MiB plus one byte under a 64 MiB address-space limit. [HashStream.lean](proofs/HashStream.lean) models block conservation, retained tails and padding. Kbuild uses SHA-1 for the x86 ORC header fingerprint. Use SHA-256 for new build artifact checksums. The [checksum model](proofs/Cksum.lean) specifies CRC byte updates and concatenation. A full proof connecting the local crate code and Linux command behavior remains open.

All 53 requested primitives have installed entry points. At that milestone the five groups provided 76 command names in total, including six from the Linux ACL and attr packages. The [additional Rust executable suite](tests/remaining-primitives.rs) passed 94 GNU 9.12 comparisons and 96 generated split comparisons on each architecture. It also checks ACL and xattr changes against the Linux package tools, preservation of hard-linked inputs, confinement of computed copy destinations, temporary-file permissions and execution of a stripped installed program. These tests qualify specific behaviors. Manifest-directed ACL and xattr restoration is outside the explicit-operand write contract. Split uses bounded buffering for size-dependent chunk modes and omits shell filters.

Lean checked the [mode rules](proofs/Mode.lean) and [ACL formulas](proofs/PosixAcl.lean). TLC explored 252 distinct states of the [copy inode model](proofs/CopyInode.tla) and found no violation of input preservation. AddressSanitizer passed 33 portable engine tests on the AArch64 development host. On x86_64 Linux, the focused ACL engine test passed Valgrind. The full static-musl engine run reported uninitialized-value branches in musl's allocator. With glibc the full engine run had no definite leaks and reported 64 bytes possibly lost in the Rust test harness's thread allocation. A 45-second x86_64 AFL++ black-box run exercised the installed split command against GNU 9.12 for 1,553 executions with zero saved crashes or hangs.

The filesystem group also includes `truncate` and one listing engine for `ls`, `dir` and `vdir`. Truncate resizes pinned regular files, preserves hard-link identities and creates missing operands exclusively. A dangling symlink cannot authorize creation of another pathname. Directory listing defaults to the working directory when invoked without operands. Recursive lookups stay beneath the selected roots on the same mount and have a depth limit of 128. The listing can read account names and timezone data for long output and query the terminal width. Each group member retains its own Linux permissions.

The [Rust comparisons](tests/listing-truncate.rs) cover 162 GNU Coreutils 9.12 cases through both invocation forms per architecture, plus pseudoterminal output, ACL markers, descendant symlink confinement and the current 4 GiB ELF input ceiling. The [permission tests](tests/primitive-confinement.rs) replace two names between pinning and resizing and verify the affected inodes. Lean checked the [rounding bounds](proofs/Truncate.lean). TLC explored all 32 distinct states of the [resize model](proofs/ResizeInode.tla) without an invariant violation. Three portable size tests passed AddressSanitizer. On x86_64 glibc Valgrind reported zero definite or indirect leaks and 64 bytes possibly lost in the test harness. An x86_64 black-box AFL++ run recorded 673 executions with no saved crashes or hangs during development. Whole-applet proofs and executable UBSan coverage remain open.

The default install now includes eleven further applets. The [executable tests](tests/coreutils-extra.rs) passed 48 GNU 9.12 comparisons per architecture, plus checks for FIFO permissions, hard links to files and symlinks, unlink behavior and signal handling. Tac currently reads up to 128 MiB per input. The named sync profile covers regular files and directories. The [command inventory](engines/coreutils-sources.tsv) tracks installed names and pending applets. Full GNU compatibility and whole-implementation proofs remain open.

At the basenc qualification, the five default groups installed 83 Coreutils entries. On both Linux architectures, `basenc` passed 732 GNU 9.12 comparisons and 256 generated cases. These cover all nine formats, short and malformed groups, wrapping, multi-block inputs and named files. The pipe regressions check that `base32` and `base64` emit a complete group while stdin remains open. The filesystem suite passed 76 comparisons per architecture, including 28 for `dircolors`. Rustbox `ls` also consumed color rules emitted by the installed `dircolors`. [Encoding tests](tests/basenc.rs) · [Filesystem tests](tests/coreutils-extra.rs)

The five engine groups install all 105 in-scope Coreutils command names by default. The four final entries are `pr` and `ptx` in the text group, `shred` in the filesystem group and `stty` in the environment group. The two Rust executable suites exercise 288 existing and 270 additional GNU Coreutils 9.12 comparisons on each Linux architecture. The latter includes generated inputs, page and index formatting, file contents after overwrite or removal, and terminal state read back from a pseudo-terminal. The test also drives two FIFOs from one producer to check ordered opens and confirms that a hard link observes truncation and a rejected symlink target retains its contents. [Existing comparisons](tests/coreutils-extra.rs) · [Final four](tests/coreutils-final.rs)

`shred` accepts regular files and can overwrite a regular file on stdout. It retains a descriptor to the selected inode through name removal. Linux name removal and the preceding identity check are separate operations, so concurrent renames in a shared directory can race with `-u`. `stty` uses the selected terminal descriptor for settings and window ioctls. `pr` works a page at a time. `ptx` indexes input bytes in memory and writes traditional-format output to an explicitly named regular file or stdout. The Lean proof covers the saturating block-rounding bounds. TLC checked all 32 states of the existing pinned-output model used by traditional ptx output. The shared primitive engine passed 41 tests under AddressSanitizer. On x86_64 the timed black-box AFL++ runs recorded 917 executions for pr and 971 for ptx with zero saved crashes or hangs. Their supervisors required termination after the time limit. Valgrind 3.22 could not execute the confined ptx body because it lacks Landlock support. A separate static musl test run reported nine uninitialized-value errors in eight contexts. A symbolized timezone-test rerun located the reported branch in the musl allocator. Executable UBSan coverage, whole-applet proofs, full GNU compatibility and the deferred kernel rebuilds remain open. [Rounding proof](proofs/Shred.lean)

For `hostid`, use the first four bytes of the machine's host ID file when available, then resolve the kernel's own hostname through the hosts file. If that fails, the applet may send IPv4 address queries for that hostname, including configured search suffixes, to configured DNS servers on port 53. It accepts no user-supplied lookup target. The transport uses connected sockets with bounded reads and checks the response against the question and transaction ID. Login reports may also resolve hosts recorded in login entries. For long reports, `pinky` may read the regular files `.plan` and `.project` beneath each requested account’s pinned home directory with the caller’s privileges. The Linux namespace tests exercise local precedence, truncated UDP with TCP fallback, login CNAME resolution, profile contents and an escaping profile symlink on both architectures. Login reports consume Linux utmp. On the test guests GNU also consults logind, which is outside the Rustbox rootfs profile.

Lean checked the Base16 and bit-order identities and bounds on each Base58 carry. TLC checked conservation and eventual completion for a writer that waits for one output group before closing stdin, exploring 12 states for a three-byte group and 23 for a five-byte group. Two portable Base58 tests passed AddressSanitizer. Valgrind on x86_64 reported zero errors and zero definite or indirect leaks, with 64 bytes possibly lost in the Rust test harness. The x86_64 black-box AFL++ differential run recorded 1,671 executions and zero saved crashes or hangs before its supervisor required termination. Full implementation proofs and executable UBSan coverage remain open. [Lean identities](proofs/Basenc.lean) · [Pipe progress model](proofs/EncodingPipe.tla)

Installed, stripped static ELF sizes in bytes for the 105-command Coreutils profile, including the ACL and xattr commands carried in the filesystem group. Each group executable is counted once.

| Target | `rustbox-fs` | `rustbox-text` | `rustbox-env` | `rustbox-hash` | `rustbox-encode` | Total bytes |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| aarch64 | 710,512 | 559,104 | 456,672 | 187,840 | 132,856 | 2,046,984 |
| x86_64 | 863,840 | 645,024 | 525,728 | 202,944 | 142,624 | 2,380,160 |

AFL++ found that GNU join 9.4 emits extra empty fields for lines ending in blanks. Rustbox matched GNU 9.12 on both saved inputs on both targets. File headers in head and tail and the %N directive in stat now share a C-locale shell quoting implementation tested with every legal filename byte. A subsequent timed x86_64 AFL++ run against 9.12 saved no crashes or hangs before the external timeout stopped the fuzzer. The Rust driver includes the minimized expected bytes and accepts `RUSTBOX_GNU_BIN` to select a versioned reference. Lean checked the archived path and index-sort models. TLC checked the cat inode model and the two-file sort scratch model. AddressSanitizer and Valgrind covered the lexical path tests. Valgrind 3.22 could not run the confined binaries because it did not implement the required Landlock call. UBSan coverage for these applets remains open.

### Flex and Bison qualification

Build the standalone test executables with `cargo build --locked --release -p rustbox-generator-abi --bins --target <triple>`. Both `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` use the static musl startup and POSIX allocator supplied by the Rust target. The qualified compiler is Rust 1.99.0. Generation requires Linux with Landlock ABI 3 or newer and seccomp filters. Each process is limited to 64 MiB of grammar input, 8 GiB of address space and 120 seconds of CPU time. Flex also limits the generated automata to 65,536 states in total.

Run `sh tests/kconfig-generators.sh LINUX_SOURCE BISON_EXE FLEX_EXE` on each target. Linux 6.12 Kconfig passed the GNU defconfig comparison and all 16 upstream tests on both. The Rustbox generators also build the Linux 6.12 device-tree compiler and module symbol-version generator. The host-tool regression checks cover nested device-tree input, byte arrays, overlays, source diagnostics, and checksums for typedef and `typeof` exports. The output-lock proof and TLC model under `proofs/` cover lock ordering. The proof assumes that every lock dependency increases in rank. Proving the generator logic also requires a specification for the supported grammar language, proofs of scanner and parser construction, and a link from those proofs to the Rust implementation and the emitted C runtime. Lean also checks stack indexing for semantic actions and the language equivalence of bounded scanner repetition. For each kernel scanner, `tests/scanner-equivalence.py CANDIDATE_C FLEX_REFERENCE_C` decodes the emitted tables and runs the Lean checker on a Flex 2.6.4 reference generated with `-8 -Cf`. The theorem establishes equal labels for explicitly declared byte rules after every finite byte string from the checked start conditions. The comparison maps the implicit default and absence of an explicit match to zero. This covers the automata. Emitted C actions, pushback and EOF handling have separate runtime tests. General generator conformance and the correspondence between the implementation and the models remain open.

Use AArch64 for routine full kernel builds during applet development. Compile for x86_64 and run focused executable and ABI checks during development. Reserve the clean x86_64 kernel build for final qualification of the integrated toolset. A dual-architecture kernel qualification requires successful clean builds on both targets with the final executables. Run `sh tests/kernel-build.sh LINUX_SOURCE ARCH BISON_EXE FLEX_EXE NEW_OUTPUT_DIR` with the Rustbox generators and a fresh output tree on each target. Require a linked kernel image, built modules with symbol versions, all three generated grammar pairs, and compiled device trees on AArch64. Record the kernel version, configuration, compiler and other host tools used. This gate qualifies the generators in Kbuild. Qualifying the Rust-only rootfs also requires running that build with the intended rootfs tool providers. Linux workload behavior defines acceptance. Reference tool comparisons provide differential evidence.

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
| rustbox-elf (eight command links) | 276,096 | 247,584 |
| flex | 213,536 | 194,528 |
| bison | 229,184 | 208,304 |
| sed and grep (one executable) | 282,880 | 254,720 |
| awk | 471,712 | 409,056 |
| bc | 194,624 | 180,016 |
| pkgconf and pkg-config (one executable) | 240,736 | 214,464 |
| objdump | 4,673,152 | 3,001,160 |
| Total executable bytes with objdump | 6,581,920 | 4,709,832 |
| Total executable bytes without objdump | 1,908,768 | 1,708,672 |

These totals count each stripped executable once and exclude filesystem allocation overhead. Both installations exceed the 1,000,000-byte size target even with objdump omitted. The Rust driver `tests/kernel-objdump.rs` compares instruction boundaries and mnemonics on native fixtures and exercises real kernel code sections. Full generator and decoder proofs and qualification of the complete Rust rootfs remain open.

The Rust driver `tests/sed.rs` checks the twelve published regex behavior profiles, confined streaming, raw input names, a GNU differential corpus, and the Linux 6.12 `scripts/mksysmap` workload. The x86_64 and AArch64 binaries reproduced 7,773,171-byte and 7,463,429-byte System.map fixtures respectively. The grep link passed 114 GNU comparisons and both syscall table generation recipes on each host. The sed engine passed its native Rust tests, ASan and Valgrind. A time-bounded AFL++ differential run entered two queue cycles and saved no crash inputs. Lean checks the capture-register transition lemmas in `proofs/SedCapture.lean`. TLC checked all 238,284 distinct states of the six-step capture model.

The confined in-place editor and recursive grep passed the Linux 6.12 configuration-merge and selftest dependency scripts on controlled fixtures on both architectures. The grep driver passed 139 GNU comparisons per target, including non-UTF-8 filenames, traversal order, and skipped descendant symlinks and FIFOs. The sed driver checks backups, concurrent edits, mode preservation, script failures, early quit and exact System.map output. The shared stripped executable is 278,288 bytes on AArch64 and 312,960 bytes on x86_64. A clean offline build reproduced both tested executables byte for byte. [Rust workflow tests](tests/kernel-text.rs) · [sed tests](tests/sed.rs) · [grep tests](tests/grep.rs)

A 65-second x86_64 black-box AFL++ run during development executed 2,097 cases with zero saved crashes or timeouts. AddressSanitizer and Valgrind exercised the filename matcher. A UBSan-instrumented C consumer compiled and ran from edited source on both architectures. Lean checks backup-before-publication and serialized edit histories in the abstract model. TLC explored 34 distinct states for two cooperating writers, including aborts before and after saving the backup. Whole-program refinement, crash durability and a fresh full kernel build are outside these results. [Fuzz driver](tests/text-edit-diff.rs) · [Lean model](proofs/SedEdit.lean) · [TLA+ model](proofs/SedEdit.tla)

### Standalone AWK qualification

The Kbuild profile uses a stripped static Linux executable built with Rust 1.99.0 and the target's musl allocator. The interpreter, parser and C-locale regular-expression engine use safe Rust with `core` and `alloc`. The authorized Linux ABI supplies startup, allocation and confined I/O.

Run `tests/awk.rs` with the installed candidate and GNU awk in a Linux test environment. Set `LINUX_SOURCE` to a Linux 6.12.0 source tree to include the six kernel programs. The original field-separator revision matched GNU awk on all six scripts and 16 differential cases, including the two linker-map scripts on a one-module fixture. The driver also checks denied file access, failed shell operations, exit status and diagnostics.

For the full build, run `tests/kernel-awk.rs SOURCE FRESH_OUTPUT BIN_DIR` in an isolated native Linux build environment with all system awk paths resolving to the candidate. The driver selects Rustbox AWK, Flex and Bison, uses the host compiler and remaining build tools, enables OF, modules and module versioning, and builds the default kernel and modules. It checks every listed module, the version section of the first module, and the presence of a nonzero symbol CRC. On AArch64 it also builds device trees. On x86_64 it independently reconstructs the ORC unwind header hash. This caught a misparsed literal brace even though the kernel shell pipeline succeeded.

The executable-level AFL++ differential harness found a default-field-separator discrepancy. The regression covers carriage return, vertical tab and form feed as data, and space, tab and newline as separators. A 75-second black-box rerun replayed the saved input, logged at least 846 executions and saved no further mismatches or hangs. The build-root Lean proof covers descriptor identity from lookup through read, assuming the specified Linux syscall semantics. TLC explored all 40 distinct states of its pinned-input model. Whole-interpreter proof, full GNU awk compatibility and UBSan coverage of the AWK executable remain open.

The x86_64 evaluator passed ASan and Valgrind in two glibc-hosted Rust tests. Memcheck reported zero errors, zero definitely lost bytes and 48 possibly lost bytes. The installed Valgrind cannot run the confined executable through Landlock. A separate UBSan run compiled Linux's `insn_decoder_test.c` against the instruction table generated by Rustbox AWK. It checked 2,499 instructions in the disassembly reformatted by Rustbox AWK.

The array, bitwise, paragraph and `gensub` revision passed 33 executable comparisons, twelve upstream GNU awk fixtures and six Linux 6.12 scripts on each target. The GCC 15.2 option generator preserved all 1,006 input records after sorting. Lean checked that the evaluator's 53-bit mask agrees with sequentially trimming the high bits for all 64-bit words. TLC rechecked the 40-state input model. The three in-process evaluator tests passed ASan and Valgrind. Memcheck reported zero errors, zero definitely lost bytes and 48 possibly lost bytes. A timed black-box AFL++ differential run logged at least 828 executions with zero saved mismatches or hangs. The x86_64 UBSan decoder consumed a fresh Rustbox-generated opcode table and checked 2,755 instructions. [Bit-mask proof](proofs/AwkBitwise.lean) · [Rust test driver](tests/awk.rs) · [GNU awk oracle difference](engines/CATALOG.md#bootstrap-engine-review)

| Clean Linux 6.12.0 build | Products | Installed AWK SHA-256 | Kernel image SHA-256 |
| --- | --- | --- | --- |
| x86_64, Ubuntu GCC 13.3.0, `x86_64_defconfig` | bzImage, 9 modules | `074ea9caba0de9792d8485603ed1b02dad455142a033ffc4e513bf80f2952de9` | `6eb02e9d9b686ba242ba8c8dd0ad075a50202f9003e8be2d8f6a705e555097f5` |
| AArch64, Debian GCC 14.2.0, `defconfig` | Image, 1,309 modules, 1,191 device trees | `2d4f2be0ad1bdb52f11f624407587a9ede9b10fb1bdfd6342971c1e2d701e0d2` | `b88e3ddf5c6f46a2cf48d3f15bb254d03f2824d5c0d343363359b9eaff5e8b08` |

On both targets the revised interpreter reproduced the preceding clean build’s `System.map` and `Module.symvers` byte for byte. The qualification covers compilation and artifact checks. Boot testing and a build using only Rustbox rootfs tools remain open.

### Standalone bc qualification

Linux Kbuild pipes the configured tick frequency to `bc -q kernel/time/timeconst.bc`. The standalone calculator executes the named file, reads that frequency through `read()`, and emits the C header used by the kernel. It uses the target's static musl startup and allocator with Rust 1.99.0. The decimal engine, parser and evaluator use safe Rust with `core` and `alloc`.

The Rust executable test compares the complete generated header with GNU bc 1.07.1 for nine frequencies from 1 to 1,024 Hz. It also checks thirteen language fixtures, 512 seeded arithmetic cases and six rejected inputs, ordered program files, and denial of missing and unsupported device inputs. Run `tests/bc.rs` as a compiled driver with arguments `BC GNU_BC LINUX_SOURCE/kernel/time/timeconst.bc`. Set `UBSAN_CC` to a native C compiler to exercise the generated header in the two generic Linux jiffies conversion expressions. Each native target passed 200,000 conversions. The three x86_64 glibc-hosted Rust arithmetic tests passed ASan and Valgrind. Memcheck reported zero errors, zero definitely lost bytes and 48 possibly lost bytes. UBSan covered the C header consumer. The Linux executable itself was exercised by the differential driver.

The supported profile is batch computation, including `-q`, `-l`, decimal arithmetic, bases, functions, arrays, loops and `read()`. The calculator bounds a program unit at 16 MiB and parser and evaluator nesting at 64. Interactive editing, GNU bytecode output, environment-controlled line length and complete GNU compatibility remain open. Lean checks the quotient and remainder invariant of the long-division algorithm. TLC explored 27 distinct states of a model in which the program reader and `read()` consume a buffered input in arbitrary chunks. A proof connecting the full Rust interpreter to a language specification remains open. [Division proof](proofs/BcDivision.lean) · [Input model](proofs/BcInput.tla) · [Rust executable tests](tests/bc.rs)

A black-box AFL++ differential run found that square roots of zero and one retained a fractional scale. All 54 saved inputs passed after correcting this. The bounded rerun logged 1,058 executions with zero saved mismatches or hangs. One stream behavior differs from GNU bc 1.07.1: when a named program calls `read()` and stdin contains additional program lines, Rustbox executes those remaining lines in order. The reference discarded them in the piped fixture. The Linux time-constant program calls `halt` after reading its one value.

During the clean builds, three runs generating a 300 Hz header on each VM took 0.07–0.27 seconds on x86_64 and less than 0.02 seconds on AArch64. The measured peak resident sets were 256 KiB and 400 KiB respectively. These measurements include startup and confinement under concurrent compiler load.

For native kernel qualification, compile `tests/kernel-awk.rs` and pass `SOURCE FRESH_OUTPUT BIN_DIR GNU_BC`. Install the Rustbox calculator at both `BIN_DIR/bc` and `/usr/bin/bc` in the build environment. Keep the GNU executable at a separate path for the independent header comparison. The driver also uses Rustbox AWK, Flex and Bison.

| Clean Linux 6.12.0 build | CONFIG_HZ | Products | Installed bc SHA-256 | Kernel image SHA-256 |
| --- | ---: | --- | --- | --- |
| x86_64 | 1000 | bzImage and 9 modules | `f3f3fef02d066d9997d6c52d4ed49b4398a9d76871a0a8e43a19119ebc954751` | `53c01dd414a930066adae38a43a28df0a9841b0d0d04bf48e851285cd36831d9` |
| AArch64 | 250 | Image, 1,309 modules and 1,191 device trees | `b1d7667f877e03ad11cfdf4f645334c64aad9e386c034f36432385e18fd10ff6` | `4a6a0cbaffff63ead108d068bde9b749ec8eefd1796a64b403088d1c7628b687` |

Both builds reproduced the preceding AWK qualification’s `System.map` and `Module.symvers` byte for byte. Each build used the host compiler and remaining host utilities. Kernel boot testing and a complete Rustbox-only userspace build remain open.

### pkgconf and pkg-config qualification

Both names use one stripped static ELF built with Rust 1.99.0 and the target musl allocator. The safe `no_std` resolver checks constraints and conflicts, expands variables, and emits ordered compiler and linker flags for public and private dependencies. The default metadata directories include the native multiarch path. For cross builds, set `PKG_CONFIG_LIBDIR` to the target metadata directories and `PKG_CONFIG_SYSROOT_DIR` to the target sysroot. An explicitly empty `PKG_CONFIG_LIBDIR` suppresses the native defaults.

Run the compiled Rust test driver with `PKGCONF REFERENCE NATIVE_PC_DIR`. Set `LINUX_SOURCE` for the four Linux 6.12 Kconfig scripts and `UBSAN_CC` for the native C library consumer. The flags comparison discounts pkgconf 1.8.1’s trailing space on each line. [Rust test driver](tests/pkgconf.rs)

| Check | Result |
| --- | --- |
| Installed commands | Both architectures agreed with pkgconf 1.8.1 on the query fixtures, all 64 forward-edge graphs on four packages, and all four Kconfig scripts with fixture metadata. Autoconf’s `PKG_CHECK_MODULES([CRYPTO],[libcrypto >= 1])` accepted the 0.9.0 interface probe and obtained `-lcrypto`. |
| Fuzzing and instrumentation | AFL++ logged 3,389 executable version comparisons with zero saved mismatches or hangs. Two x86_64 parser tests passed ASan and Valgrind with zero errors, zero definitely lost bytes and 48 possibly lost bytes. A UBSan-linked libelf/libcrypto consumer ran on both architectures. |
| Lean and TLC | Lean checked decimal version-segment ordering, seccomp jump offsets, descriptor membership and pinned inode identity. TLC checked 40 states of the inode rename model and 208 of the two-directory search model, including lookup order and termination. [Version proof](proofs/PkgVersion.lean) · [Seccomp proof](proofs/PkgLookup.lean) · [Inode proof](proofs/AwkRoot.lean) · [Search model](proofs/PkgSearch.tla) |
| Shared I/O regressions | Each target passed 33 AWK comparisons plus confined input checks, 114 grep comparisons and 13 strings comparisons through each entry point. The x86_64 AWK shift tests used the qualified GNU awk 5.4.1 oracle. The distribution’s 5.2.1 differs for shifts of 64 or more. |
| Time and memory | Three `--libs libcrypto libelf` runs during kernel compilation took 0.02–0.07 seconds with 256 KiB peak RSS on x86_64 and at most 0.01 seconds with 400 KiB on AArch64. |

For a clean build, run the same driver with `--kernel KERNEL_AWK_DRIVER SOURCE FRESH_OUTPUT BIN_DIR GNU_BC`. It enables module signing, forwards Kbuild’s `HOSTPKG_CONFIG` calls to `BIN_DIR/pkg-config`, and checks their exit status and linker flags. This catches Kbuild’s silent fallback to `-lelf` or `-lcrypto`. The environment supplies the compiler and OpenSSL command for key generation. [Build environment](#standalone-bc-qualification)

| Clean Linux 6.12.0 build | Recorded package queries | Products | Installed pkgconf SHA-256 | Kernel image SHA-256 |
| --- | ---: | --- | --- | --- |
| x86_64, Ubuntu GCC 13.3.0 | 18 | bzImage and 9 modules | `f4f835c3eb4327256502ce925be5d65314b94877f074e59a3c9bea6a35ed9660` | `2f1f6074d9bf2d82c6c9ac2c62f6267f0f65329ac1969a1398bc347339db1e4e` |
| AArch64, Debian GCC 14.2.0 | 16 | Image, 1,309 modules and 1,191 device trees | `542082b4fe00027e6e08da4224eb34296da8e245e87db06ff0a54395a60a744f` | `a19322c5947a9fda983ebf91182340eaa0c26ce728b83a8bd6cee991aa62f77b` |

The clean kernel builds above used the recorded binaries before fragment integration. The updated executable passed the four Kconfig scripts, the 64 dependency graphs, and UBSan C consumers for libelf/libcrypto and paired forced includes on each architecture. Its stripped size grew by 11,456 bytes on x86_64 and 9,520 bytes on AArch64. The updated SHA-256 digests are `55147a07fa1fab8d8d501b0eebd62a61e754dead4c62ff746ef1ed28ad22db6a` and `2e3d0fcd39910adf76d9d4c4713760fcdaa5ff1ee6f7c95462bbdda4db96b25e` respectively.

The fragment parser handles quoted flags, paired compiler options and repeated archives in linker groups. Detached `-I`, `-L` and `-l` operands render in joined form. The `--define-prefix` profile follows Linux pkgconf 1.8.1 for absolute SDK search directories ending in `/pkgconfig`. An explicit operand such as `/sdk/lib/pkgconfig/zlib.pc` selects that file when its parent matches a pinned directory. Relative operands require a matching relative search directory. Package-supplied dependency names still require a single component. Lean verifies that grouping option operands preserves the order and multiplicity of the tokens in one field. [Grouping proof](proofs/PkgFragment.lean)

On x86_64, a 40-second black-box AFL++ run recorded 1,039 executions of the version and quoted-flag differential driver with zero saved mismatches or hangs. The harness required a timeout to stop its idle forkserver after the measurement. All four parser and fragment unit tests passed AddressSanitizer and Valgrind. Valgrind reported zero errors, zero definitely lost bytes and 64 possibly lost bytes. TLC rechecked all 208 distinct states of the pinned-directory search model.

The Linux pkgconf 1.8.1 profile now supports `--list-all`, `--list-package-names`, `--print-provides` and `--no-provides`. Direct package names take precedence. Provider lookup tests the advertised version range and returns the selected package’s own version for `--modversion`. The reference requires a versioned offer to satisfy a virtual lookup. Metadata enumeration stays inside the pinned directories, and each regular file is pinned again before use. The resolver accepts UTF-8 metadata with limits of 64 directories, 1,024 entries, 64 dependency levels, 65,536 traversal steps and 16 MiB for input and expansion. Scanning caps each candidate’s expansion at 1 MiB.

The flag collector handles public, private and internal dependencies, static and pure linking, MSVC output, and fragment type filters. Both targets passed 147 reference comparisons for versioned providers and 608 checks over the 76 files in upstream’s `tests/lib1`. Sorted `--list-package-names` output also matched the reference over 77 packages in the x86_64 library metadata directory and eight in the AArch64 directory. Set `PKGCONF_UPSTREAM_TESTS` to that directory to reproduce the fixture checks. Four fixtures have explicit Rustbox expectations. Detached include operands stay attached during filtering, shell substitutions are escaped, malformed flag quoting fails, and oversized expansion fails. The expanded CLI qualification below covers the additional selectors and personality files. [Reference fixture corpus](https://github.com/pkgconf/pkgconf/tree/5436648cd4c890fa1e99be82adc333dad4f50eff/tests/lib1)

TLC explored 130 states of the discovery and replacement model. Lean checks the directory-record progress bound and the descriptor-filter jump targets. The virtual-provider decision matches the measured reference table for every pair of operators and all three possible endpoint orderings. [Provider proof](proofs/PkgProvides.lean) A 40-second black-box AFL++ run logged 158 executions comparing package versions, quoted flags and virtual providers, with zero saved mismatches or hangs. Valgrind reported zero errors, zero definitely lost bytes and 64 possibly lost bytes across four unit tests. AddressSanitizer passed all four. Both architectures passed the UBSan-linked C consumers, the 12 concurrent replacement trials, the search-only directory test, 114 GNU grep comparisons and 13 GNU strings comparisons per command entry point. The AFL harness used a timeout at shutdown. [Discovery model](proofs/PkgDiscovery.tla) · [Lookup proof](proofs/PkgLookup.lean)

The final provider-aware executables passed two clean Linux 6.12.0 builds with module signing enabled. The driver checked Kbuild’s recorded compiler and linker queries. The kernel configuration, `System.map` and `Module.symvers` on each target matched the preceding pkgconf qualification byte for byte. These builds used the host compiler and OpenSSL. Kernel boot and Rust-only rootfs qualification remain open.

| Target | Kbuild package queries | Kernel products | Installed pkgconf SHA-256 | Kernel image SHA-256 |
| --- | ---: | --- | --- | --- |
| x86_64 | 18 | bzImage and 9 modules | `d384c81d20f80c8a2828a4c7e43566860e0a04de4fe2498473a4177f60abae9c` | `b5d27d34439d9b0ecc93ba1d5f46ae857c5e542b0d19abb4dc1dec5fc5d1e1c2` |
| AArch64 | 16 | Image, 1,309 modules and 1,191 device trees | `81d02d42dfa9c76329d10cf068be08e361f4b357d9ee22f6342a079493ad18b2` | `b30f51212f4bf38eed21dd127a7568a1419eedd50088f1da0d252fffd22da9a7` |

#### Linux pkgconf 1.8.1 CLI and resolver verification

The installed executable recognizes all 58 Linux option names in the full 1.8.1 reference. The Rust differential driver covers requirement and variable queries, explicit-file cycles, dependency graphs, simulation, traversal depth, compiler environment filtering, sysroots, diagnostics, audit logs and explicit cross-compilation personalities. At the initial CLI qualification the stripped executable was 235,104 bytes on x86_64 (SHA-256 `c2286cc042f1378ee00590484bf77e07528092e3f0ef8d23ea4b92400346add8`) and 209,824 bytes on AArch64 (`baeaa9800bf92e58d101becbe163e9488d7711036a1ff961bf0e83f41cea500b`). [Driver](tests/pkgconf.rs) · [Upstream CLI](https://github.com/pkgconf/pkgconf/blob/5436648cd4c890fa1e99be82adc333dad4f50eff/cli/main.c)

| Upstream Linux tests | Result |
| --- | --- |
| Nine original ATF suites on x86_64 | Reference 123/123, Rustbox 116/123 with the original search roots. |
| Four cases rerun with their directories pinned | `basic/arbitary_path`, `basic/libs_circular_directpc`, `basic/relocatable` and `regress/pcpath` all passed. The cyclic case checks linker order when a directly opened file is referenced again by package name. |
| Three intentional differences | `parser/paren_quoting` expects unescaped shell metacharacters. Rustbox escapes them. `regress/malformed_quoting` expects success on malformed quotes. Rustbox reports an error. `regress/billion_laughs` exceeds the expansion budget and fails closed. |
| Both native architectures | 608 fixture/profile checks, 147 virtual-provider comparisons, 64 four-package dependency graphs, four Linux Kconfig scripts and the UBSan-linked C consumers passed. |

For the ATF comparison, use the pinned upstream test tree with its generated `tests/test_env.sh`. Set its default `pcpath` from the reference executable’s `--variable=pc_path pkg-config`. Put the selected executable first on the test PATH and run each ATF case in a fresh directory. The suites are `basic`, `requires`, `regress`, `parser`, `sysroot`, `conflicts`, `version`, `framework` and `provides`. The four pinned reruns add the current directory, `tests/lib1`, `tests/lib3` and `tests/lib-relocatable/lib/pkgconfig` to `PKG_CONFIG_LIBDIR`.

Personality selection takes an explicit file path. Upstream also searches for triplet-named files implicitly. Rustbox parses `WantDefaultPure` and `WantDefaultStatic` as booleans. Shell assignments from `--env` preserve embedded apostrophes. A Rust regression passes the result through `sh` and compares its value with the direct linker flags. Lean proves round-trip decoding and the exact expansion size for the quoting rule. [Quoting proof](proofs/PkgFragment.lean)

Help, attribution, debug traces and some validation diagnostics use Rustbox text. The CLI version probe reports the 1.8.1 compatibility target. Comprehensive equivalence for arbitrary command combinations and metadata remains unproved. [Upstream test suites](https://github.com/pkgconf/pkgconf/tree/5436648cd4c890fa1e99be82adc333dad4f50eff/tests)

Lean proves that the executable graph specification returns the precise ordered visit trace exactly when every selected dependency resolves and the selected packages have no conflict. The catalog theorem includes direct-file precedence, rejection of an incompatible direct version, and selection of the first eligible virtual provider. It covers arbitrary ordered roots, repeated edges, cycles, lookup failures and depth limits on a fixed database, with the public/private edge selection supplied by the caller and sufficient traversal and byte budgets. Lean also checks the exact 49-byte provider table used by Rust for all 147 operator/ordering combinations. TLC explored 286 distinct states in the two-writer audit model and checked locking, record integrity and termination. The four parser/fragment unit tests passed ASan and Valgrind on x86_64. Valgrind reported zero errors, zero definitely lost bytes and 64 possibly lost bytes. A black-box AFL++ run exercised version, fragment and provider handling for 40 seconds. The expanded harness added graph reports, depth limits and environment output. It ran for 240 seconds and recorded 1,351 executions with zero saved crashes or hangs. Both runs used a timeout to stop the idle forkserver after measurement. [Traversal proof](proofs/PkgTraversal.lean) · [Provider proof](proofs/PkgProvides.lean) · [Audit model](proofs/PkgAudit.tla)

The shared Linux I/O layer passed 114 grep comparisons, 13 strings comparisons through each entry point and 33 AWK comparisons plus confinement checks on each architecture.

The Rust driver ran the installed binary on all 512 directed graphs on three labeled packages. Four profiles exercise ordinary lookup, an absent package, a declared conflict and bounded depth. Lean checked each of the 2,048 observed exit outcomes and ordered node traces per architecture against the proved resolver. To reproduce, compile `tests/pkgconf.rs` on Linux and run it with `--graph-certificate PKGCONF NEW_FILE.lean`. Build `proofs/PkgTraversal.lean` with `lean -o /tmp/PkgTraversal.olean proofs/PkgTraversal.lean`, then run `LEAN_PATH=/tmp lean NEW_FILE.lean` using Lean 4.36.0.

The end-to-end Rust refinement proof remains open. Charon extracted the AArch64 crate. Aeneas could not translate the complete query, parser and graph traversal because of loop exits and unsupported string-pattern and allocation-library operations. The graph theorem takes parsed packages and lookup results as inputs. Proving the Rust parser, expansion, filesystem contract and flag rendering against the specification still requires source-level refinement. An earlier focused extraction translated the version-operator dispatcher only with its version comparison treated as an external function. Including the comparison body failed Aeneas loop-context matching. The external declaration supplies no proof of that operation. To reproduce the attempted whole-crate extraction with hax 0.5.0, run `cargo hax into lean --charon-args='--targets aarch64-unknown-linux-musl'` from `applets/pkgconf` with Charon `nightly-2026.10.31` and Aeneas `build-2b9e3ea`.

The AArch64 release binary above passed a clean Linux 6.12.0 build with module signing enabled. All 16 recorded Kbuild package queries passed, producing the kernel image (SHA-256 `b0399a3d0c02867cba0bf4b27ac721d46e0fad619dbda7d40f755ccfdf306f2b`), 1,309 modules and 1,191 device trees. The configuration, `System.map` and `Module.symvers` matched the preceding qualification byte for byte. This run used the host compiler and OpenSSL. Boot testing and the final integrated x86_64 kernel rebuild remain open.

#### Version comparisons and dependency constraints

Under `LC_ALL=C`, pkgconf 1.8.1 treats `1a` and `1A` as equal. When the complete strings differ by more than ASCII case, it compares letter runs bytewise, so `1a` sorts after `1A.`. Rustbox implements both behaviors without allocation. It compares the full metadata version within the existing input limit. In the reference, a common prefix of 5,119 bytes can hide a differing suffix. The Rust tests cover both sides of that boundary. [Version implementation](applets/pkgconf/src/version.rs) · [Reference comparator](https://github.com/pkgconf/pkgconf/blob/5436648cd4c890fa1e99be82adc333dad4f50eff/libpkgconf/pkg.c#L805)

Lean checks that a model renders the complete production comparator source and that its result equals an independent segment scanner for every pair of byte sequences. It proves that significant digit counts and unsigned byte ordering agree with arbitrary-precision decimal comparison. A build-time source check ties the direct dependency operators to the table whose accepted and rejected orderings are proved. This boundary trusts the source rendering, Rust’s ASCII, slice, iterator and ordering contracts, and the compiler. Aeneas extraction of this implementation stops at the borrowed-slice iterator. [Lean proof](proofs/PkgVersion.lean)

On each architecture, the Rust driver compared the installed tool and pkgconf 1.8.1 on all 576 ordered pairs of 24 versions. Lean checked the observed results against the model. Run the driver with `--version-certificate PKGCONF REFERENCE NEW_FILE.lean`, compile the proof with `lean -o /tmp/PkgVersion.olean proofs/PkgVersion.lean` and check the observations with `LEAN_PATH=/tmp lean NEW_FILE.lean`. Additional fixtures expand variables in both a dependency and its virtual provider, then check the shared and static linker output and the failure status for an incompatible version. The 240-second black-box AFL++ run recorded 978 executions and zero saved crashes or hangs. [Rust driver](tests/pkgconf.rs)

| Installed executable | Stripped bytes | SHA-256 |
| --- | ---: | --- |
| AArch64 | 209,952 | `b7e208cc4ba7cc7e4101feb99fa62c54f07818b1dbbcc567664c4a493069cd6b` |
| x86_64 | 235,264 | `32b18df7b976e51ce9187c6524b49f20074eb60646599fdc9476a7de4dee3750` |

The clean AArch64 Linux 6.12.0 build passed all 16 recorded Kbuild queries and produced 1,309 modules, 1,191 device trees and an `Image` with SHA-256 `cedab37be013915f9f54fe5d9d14331d97b41fd4fb3795372853c62956ab0e49`. The parser, expansion, filesystem lookup and final flag rendering remain open in the whole-resolver proof.

#### Raw package metadata and graph inputs

A comment ending in a backslash used to consume the following dependency declaration. For example, `probe=ok # ignored\` followed by `Requires: missing` made `--exists` succeed. The parser now ends the comment at its physical newline. It also keeps a quoted hash as a literal and distinguishes an even run of backslashes from a line continuation. Rustbox accepts LF and CRLF continuations with indentation and operators without surrounding spaces. The Rust driver checks these extended forms against the Rustbox model. [Parser](applets/pkgconf/src/pc.rs) · [Executable tests](tests/pkgconf.rs)

Lean checks the following properties of the executable metadata model. A successful expansion has a finite derivation from the original definitions and seed values, and its UTF-8 byte length fits the shared budget after nested lookups. The dependency parser accepts exactly its token grammar. Each graph edge has an ordered source field, expanded value and parsed request. For a fixed list of installed package candidates, the model checks direct and virtual version constraints, preserves dependency order, and rejects selected conflicts. [Metadata proof](proofs/PkgMetadata.lean)

The model starts with UTF-8 files in search order, prepared variable overrides and an available per-file expansion budget. It parses all supplied candidates. The installed resolver discovers and reads candidates on demand and also validates flag quoting. Full Rust refinement, filesystem selection, global resource accounting and flag rendering remain open. Focused Charon extraction succeeded for the production `expand` and `requirements` functions on AArch64. Aeneas stopped on Rust string-pattern operations, including `rsplit_once` in `requirements`.

Both installed executables passed 137 observations each. These covered 26 raw-metadata fixtures, 104 graph status and ordered-trace checks across shared and static queries with and without a variable override, and 33 exact variable values. The earlier 2,048 graph observations per architecture also passed. Reproduce with Lean 4.36.0 and the standalone Rust driver on Linux:

```sh
proofdir=$(mktemp -d)
export LEAN_PATH="$proofdir"
for m in PkgTraversal PkgProvides PkgVersion PkgMetadata PkgDirectory PkgBudget PkgCache; do
    lean -o "$proofdir/$m.olean" "proofs/$m.lean" || exit 1
done
rustc --edition 2024 tests/pkgconf.rs -o "$proofdir/pkgconf-tests"
"$proofdir/pkgconf-tests" --metadata-certificate "$PKGCONF" "$REFERENCE" "$proofdir/Observed.lean" &&
    lean "$proofdir/Observed.lean"
"$proofdir/pkgconf-tests" --lookup-certificate "$PKGCONF" "$REFERENCE" "$proofdir/Lookup.lean" &&
    lean "$proofdir/Lookup.lean"
"$proofdir/pkgconf-tests" --budget-certificate "$PKGCONF" "$proofdir/Budget.lean" &&
    lean "$proofdir/Budget.lean"
"$proofdir/pkgconf-tests" --cache-certificate "$PKGCONF" "$REFERENCE" "$proofdir/Cache.lean" &&
    lean "$proofdir/Cache.lean"
```

The nine original ATF suites passed 116/123 with the original search roots. Both architectures passed 608 upstream fixture checks, the four Kconfig scripts and the UBSan-linked libelf/libcrypto consumer. On x86_64 all five Rust unit tests passed ASan and Valgrind, with zero Valgrind errors or lost bytes. A 240-second black-box AFL++ run compared comments, escape parity, versions, flags and providers against pkgconf 1.8.1 in 952 executions with zero saved crashes or hangs. TLC rechecked search, discovery and audit with 208, 130 and 286 distinct states respectively.

| Installed executable | Stripped bytes | SHA-256 |
| --- | ---: | --- |
| AArch64 | 210,288 | `18a968786bc6c79962e593e0948c54419a015d9f77330353535e4da2be4a76b5` |
| x86_64 | 235,616 | `d7895f17366584d2d388b508401785420b4278744ac4d0497692c933d31f2ca1` |

The clean AArch64 Linux 6.12.0 build passed all 16 recorded package queries and produced 1,309 modules and 1,191 device trees. The kernel `Image` SHA-256 was `08550b8f284bfa66e633c6b425e1a1aa4bc2f122cfece7a79b8a13241fed9ef9`. The configuration, `System.map` and `Module.symvers` matched the preceding build byte for byte.

#### Which package file a query selects

`PKG_CONFIG_PATH` has first priority. By default the resolver next searches the personality's directories, followed by each `--with-path` directory in argument order. Each such argument names one directory, including when its name contains a colon. Setting `PKG_CONFIG_LIBDIR` replaces that entire default list. An empty setting clears it. With `--env-only`, only `PKG_CONFIG_PATH` participates. Package names ending in `-uninstalled` follow the normal suffix rules too. For example, querying `x-uninstalled` prefers `x-uninstalled-uninstalled.pc` when available. These behaviors match pkgconf 1.8.1.

For a fixed snapshot of pinned directories and sufficient shared resources, Lean proves that the first present direct file determines the result, including failure when its version is incompatible. When direct lookup misses, the first eligible virtual provider in directory enumeration order wins. The model connects that choice to version checks, dependencies and conflicts. A source check covers the Rust suffix loop. Refinement of the complete resolver still requires shared resource accounting, cache behavior and flag rendering. [Directory proof](proofs/PkgDirectory.lean)

The Rust driver recorded 1,129 real lookup results on each architecture. Lean checked all of them against snapshots of the fixture directories. Of these, 1,126 also matched pkgconf 1.8.1 in exit status and exact output. The other three checked Rustbox policy for an invalid direct file, a directory in its place and an explicit file outside the search roots. TLC explored 9,728 distinct search states with replacements between probes and before reopening a pinned file. Both preference modes satisfied search order, inode identity and termination under weak fairness. [Executable tests](tests/pkgconf.rs) · [Search model](proofs/PkgSearch.tla)

The 240-second AFL++ differential run exercised randomized search layouts in 756 executions. It saved one timeout on the three-byte input `ywy` and no crashes. That input passed all 30 direct replays in 0.22–0.31 seconds. A 120-second rerun with that seed in the isolated fuzz environment used a four-second timeout per execution and saved no crashes or hangs in 460 executions.

| Installed executable | Stripped bytes | SHA-256 |
| --- | ---: | --- |
| AArch64 | 210,560 | `475f73131a0f9765fa8988e709bf18c6ec6315e99fcdcfdb10e1c2df5070d2d3` |
| x86_64 | 235,648 | `885cf32ba638f1a9af54020e8ae88b41be446c3ec028da3a18b127ba32943c6b` |

The clean AArch64 Linux 6.12.0 build passed all 16 recorded Kbuild package queries and produced 1,309 modules and 1,191 device trees. The `Image` SHA-256 was `c34a089b5a40f7d876e239c2be4437bf6f5e263c7c626c60d6c3a874123ee87d`. The configuration, `System.map` and `Module.symvers` matched the previous qualification. Kernel boot and the final integrated x86_64 kernel rebuild remain open.

#### Shared metadata byte budget

A query starts with 16 MiB for metadata reads, copied definitions and variable expansion. Each named file may supply up to 1 MiB of input. During virtual-provider discovery each candidate may also spend up to 1 MiB on expansion, subject to the remaining query balance. A failed candidate still consumes the bytes read and the expansion it attempted up to that ceiling. A malformed candidate with one byte left is skipped. If it exhausts the query balance, the scan returns an error. Valid metadata can succeed on the last byte. A cache hit incurs no second read or expansion. The separate limit on directory enumeration counts bytes returned by `getdents64`.

Lean proves a necessary and sufficient condition for any sequence of valid named files in the accounting model. Each file must meet its input limit, and the sum of all reads and parser charges must fit the starting balance. The proof also establishes the exact debit on local scan exhaustion. The metadata parser carries the remaining allowance through graph fields and unused variables. Its raw-file theorem bounds input bytes, copied definitions and the final balance together. The load model takes the read chunks, parser charges, cache decisions and parse outcome as inputs. Heap usage, syscall implementation, cache selection and flag rendering remain outside that theorem. [Accounting proof](proofs/PkgBudget.lean) · [Metadata parser proof](proofs/PkgMetadata.lean)

On each architecture the Rust driver exercised 35 queries against the release executable identified above. Lean checked the 35 outcomes plus three final balances from parsing the raw UTF-8 metadata. Fixtures cover exact limits and their adjacent bytes, direct and virtual queries, repeated cached and uncached loads, and malformed providers. Reducing the model's shared allowance by one byte caused three certificate checks to fail. The 137 raw-metadata observations and 1,129 directory observations per architecture also passed with the revised parser model. TLC rechecked search, discovery and audit in 9,728, 130 and 286 distinct states respectively. [Rust fixtures](tests/pkgconf_budget.rs)

Both architectures exercised 68 combinations of size, query type and expansion against the upstream executable and the Rustbox limits. On x86_64, 120 seconds of black-box AFL++ recorded 722 executions with zero saved crashes or hangs. Both architectures passed 608 upstream fixture profiles, four Kconfig scripts and the UBSan-linked library consumer. All five pkgconf unit tests passed ASan. Valgrind's default Rust test-runner invocation reported zero errors and zero lost bytes. With `--test-threads=1`, Valgrind reported 64 possibly lost bytes in the Rust test runner's thread and completion-channel allocation, with zero definitely lost bytes. The installed binaries have the exact SHA-256 hashes from the directory-lookup qualification.

#### Cache identity and bounded cyclic dependencies

A physical cache entry belongs to a pinned directory and filename. A positive hit reuses its parsed data and byte charges. Missing files and skipped scan entries can be probed again. Provider enumeration finishes once per query, including an empty enumeration. The installed tools check ancestor identity after package lookup. Unbounded queries stop an active physical cycle. For an explicit traversal depth, pkgconf 1.8.1 distinguishes the object matched by a dependency edge from the file supplying its metadata. Direct names can reuse a registered object, uninstalled spellings can register a new one, and virtual and explicit-file lookups can match separate objects. Rustbox now preserves those identities for bounded cached traversal. With `--no-cache`, bounded traversal visits fresh objects in declaration order down to the requested depth. The 64-level, 65,536-step, 1,024-entry and byte limits still apply. The table of bounded dependency matches is also capped at 65,536 edges per query. [Resolver](applets/pkgconf/src/lib.rs) · [Upstream package lookup and traversal](https://github.com/pkgconf/pkgconf/blob/5436648cd4c890fa1e99be82adc333dad4f50eff/libpkgconf/pkg.c)

The regression fixture has `a` require `b, b`, and `b` provide `v` and require `a`. For `--no-cache --maximum-traverse-depth=4 --libs a v b` the previous release returned `-lb -la`. With a caller referencing `liba` and `liba` referencing `libb`, that left an unresolved symbol on both architectures. The corrected executable returns `-la -lb` and links the two real archives. Its audit also matches upstream on all 21 visits in this mode and all nine with caching enabled. [Rust test and link fixture](tests/pkgconf_cache.rs)

Lean verifies stable physical cache hits, unique cached file keys, cold-load charges, persistence of dependency-edge matches and the bounded order of fresh visits. The Rust driver checked 428 observations on each architecture, including 256 ordered read and audit traces and 162 graphs mixing installed, uninstalled and virtual names. It also exercised the depth, work and entry ceilings. The existing byte-budget certificates now derive direct cache hits from the ordered file requests. TLC checked replacement of a file between two probes and between pinning and reading in 180 distinct states. The model assumes the selected package files and their parser charges. Whole-resolver Rust refinement and flag rendering remain open. [Cache proof](proofs/PkgCache.lean) · [TLA+ model](proofs/PkgCache.tla)

| Installed executable | Stripped bytes | SHA-256 |
| --- | ---: | --- |
| x86_64 | 239,296 | `36add9e77f9d978f806e177ddac8804d05c656533f9d7cb8509f58fc563e590a` |
| AArch64 | 213,264 | `7f5e6c9303c509116eee6b397d09c1c3ea3c0e48e28aa8c6e547d5a0f5d25eb0` |

The clean AArch64 Linux 6.12.0 build passed all 16 recorded Kbuild package queries and produced 1,309 modules and 1,191 device trees. The `Image` SHA-256 was `7169cdfc1ccc291b8582df4c9522f94339d6eb62c9e7e668555538a23c656a37`. The configuration, `System.map` and `Module.symvers` matched the previous build. Kernel boot and the final integrated x86_64 kernel rebuild remain open.

Each target also matched upstream on 192 differential profiles with public, private and acyclic dependencies. The two bounded x86_64 AFL++ runs recorded 237 and 248 executions with zero saved crashes or hangs. Both targets passed the previous budget, lookup, graph, metadata and version certificates, 608 upstream fixture profiles, four Kconfig scripts and the UBSan-linked library consumer. The nine original x86_64 ATF suites reproduced the 116/123 baseline, with four additional passes under explicit search-directory pins. All five Rust unit tests passed ASan. Valgrind reported zero definitely or indirectly lost bytes and 64 possibly lost bytes in the Rust test runner’s thread and completion-channel allocation.

#### Compiler and linker flag rendering

Rustbox retains forwarded linker options in command-line order, including repeated `-Wl,` controls and `-Xlinker` operands. The previous executable could remove the first pair of delimiters from two consecutive archive groups. The regression links a caller against two archives with a cyclic symbol dependency and runs the executable on both architectures. Include and library search directories now use their own normalization and system-directory filters in either metadata field. The library-name selector also classifies `-lib:alpha` as an ordinary flag. [Rust consumer tests](tests/pkgconf_render.rs)

The renderer preserves a leading tilde and literal newlines when a shell reads the emitted arguments. The MSVC response-file renderer escapes embedded quotes and backslashes before quotes. Three upstream fixture profiles expect unescaped embedded quotes. With the original `quotes.pc`, Clang's Windows response-file reader expands the reference macro to the identifier `bla`. It expands the Rustbox macro to the C string literal `"bla"`. Preserving forwarded state controls can also differ from upstream's duplicate removal.

Each installed architecture passed 42 mixed-field selector and sysroot comparisons, 13 shell argument round trips, the 608 upstream fixture profiles with the documented exceptions, four Kconfig scripts and the UBSan-linked libelf/libcrypto consumer. Lean checked 260 argument encodings from each executable. The proof covers POSIX word round trips in the modeled quoting grammar and retention of every fragment marked order-sensitive through duplicate removal. Classification of all Rust fragments, MSVC parsing and refinement of the complete resolver remain open. Run the Rust driver's `--render-certificate BIN OUTPUT` mode and check the generated file with Lean and `PkgFragment.olean` on the search path. [Fragment proof](proofs/PkgFragment.lean)

The x86_64 black-box AFL++ run executed 273 cases in 120 seconds and saved zero crashes or hangs. A watchdog terminated the idle forkserver after measurement. The six Rust unit tests passed ASan. Valgrind recorded zero errors, zero definitely or indirectly lost bytes and 64 possibly lost bytes in the Rust test runner. TLC rechecked the cache and file-replacement model across 180 distinct states.

| Installed executable | Stripped bytes | Increase | SHA-256 |
| --- | ---: | ---: | --- |
| x86_64 | 240,736 | 1,440 | `d2965a5495894e9b58d51400700ea96bba7d8dd204fa1f385072bf5f2a3110f8` |
| AArch64 | 214,464 | 1,200 | `0ab3c411b368d1bccd5f02ab4c2ce50cf22e3fc7b8956085c0377a95f0be59b9` |

The clean AArch64 Linux 6.12.0 build passed all 16 recorded Kbuild queries, produced 1,309 modules and 1,191 device trees, and emitted an `Image` with SHA-256 `226cd54063d87cb7d85fee46911807c7f0836b7c1a37fed23badd7ff32d4429e`. Both architectures passed the previous six resolver certificate suites. The unmodified x86_64 ATF suites passed 116/123 with the original search roots. Four more passed with explicitly pinned directories. The remaining three check parenthesis quoting, malformed quoting and the expansion limit. This run used the earlier kernel configuration.

#### Resolver proof and kernel boot

For the default dynamic `--libs-only-l` query, Lean follows raw metadata from a fixed snapshot of pinned directories through tokenization, dependency and conflict checks, linker group ordering, duplicate handling and shell quoting. The result theorem accounts for NUL rejection, the 16 MiB fragment charge and the UTF-8 size of the complete output line, including its final space and newline. It assumes prepared variable bindings, a per-file expansion budget and a fixed filesystem snapshot. The Windows response-file proof checks the pending-backslash loop, quoting and the library suffix. [Directory and flag theorem](proofs/PkgDirectory.lean) · [Fragment proof](proofs/PkgFragment.lean) · [Response-file proof](proofs/PkgResponse.lean)

Lean checked 948 observations from each installed executable: 278 POSIX and 556 Windows encodings, 54 classification results and 60 complete public-library queries. The query checks include exact success bytes, failure status and empty stdout, malformed fields, cycles, missing dependencies, conflicts, repeated archives, Unicode and embedded NUL. The six earlier certificate suites also passed on both architectures. TLC checked the audit (286 states), discovery (130), cache (180) and search (9,728) models without invariant or liveness violations. The complete Rust refinement remains open. Charon's full-entry extraction ended with SIGKILL. A focused extraction of the two Rust renderers succeeded, but Aeneas stopped at the string-pattern trait in Rust core. An isolated experiment replaced the two string-pattern calls with equivalent byte and character checks. Aeneas then failed to translate the bodies of both renderers at control-flow branches. [Executable certificate driver](tests/pkgconf_render.rs)

The indexed flag-order proof checks the map mutation block against the Rust source. With ordered-map lookup, insertion, removal and ascending iteration as modeled, Lean proves that forwarded linker controls and non-search flags inside a group retain every occurrence in its original order. This includes a group opened in a public field and closed in a private field. The directory theorem now uses this indexed model. Another 100 queries compare the model with exact output bytes from each installed executable, bringing the rendering certificate to 1,048 observations per architecture. [Indexed model](proofs/PkgOrder.lean) · [Rust loop correspondence](proofs/PkgRustOrder.lean) · [Executable checks](tests/pkgconf_render.rs)

The boot test uses a small initramfs with `rust-init` as PID 1. Its guest probe checks a transitive static-library query, a missing package and an attempted lookup through a symlink outside the pinned directory. The previous kernel images on both architectures booted and rejected the query with the expected Landlock error. [Rust boot driver](tests/pkgconf-boot.rs)

The integrated profile enables Landlock and selects Rustbox's ELF tools as Kbuild make variables. It also checks stderr for diagnostics that a successful shell pipeline could otherwise hide. During qualification this detected a missing `objdump -r` in the EFI stub check. The standalone objdump now reads static REL and RELA records using the symbol-table reader and relocation names shared with readelf. On both architectures, Linux's own stubcopy recipe accepted a relative reference and rejected a forbidden absolute reference. [Kernel build driver](tests/kernel-awk.rs) · [EFI and GNU relocation comparisons](tests/kernel-objdump.rs)

The Landlock-enabled ARM64 kernel passed all 16 recorded Kbuild queries, produced 1,309 modules and 1,191 device trees, and booted the confined package probe under `rust-init`. Its `Image` SHA-256 was `0f050bcb3a04db8b3a8c951070068fd6ad48f69de574c74b359b865bdbdd3518`. The product checker compared the entire `System.map` with GNU nm. Replaying the kernel recipe with the final relocation-column formatting reproduced all 33 EFI stub objects byte for byte. [Product checks](tests/kernel-products.rs)

The clean x86_64 build passed 18 recorded Kbuild package queries and produced nine modules. Its `bzImage` (`aa208c5420e6dca7fc41a095401df41b172817bd8732ef3cb94e4de72a476487`) booted the confined query. The ELF tools were updated while that build was compiling. Kbuild subsequently reran all 154 earlier ELF command records and dependent targets on a private tmpfs copy with the final binaries. The replay passed the product and GNU comparisons, reproduced all 19 EFI stub objects byte for byte, and retained the clean build’s `System.map`, `Module.symvers` and configuration. Its `bzImage` (`dc2b30b744126d2c67c0a5c024fb0e4f76da83b971a694ab85c19c836df9850e`) also booted and passed the confined query. An initial scratch-overlay replay had stopped at the existing output-xattr check.

The installed relocation reader matched GNU on a UBSan-linked consumer on both architectures. The fixture executed successfully. Native tests also checked invalid symbol-table links, incorrect entry sizes and out-of-range relocation symbol indices. A two-minute black-box AFL++ run on x86_64 compared complete relocation output with GNU for 743 generated inputs and saved zero crashes or hangs. The malformed-table test passed AddressSanitizer on x86_64. Valgrind reported zero errors and zero definitely lost bytes, with 48 possibly lost bytes allocated by the Rust test runner’s thread initialization.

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
