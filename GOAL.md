# Rustbox goal

## Part 1 — Architecture and delivery

1. Build modern, lightweight Linux tools from first principles. Use an event-driven architecture to deliver BeOS-inspired responsiveness, reliable multitasking, and a clean interface.
2. Implement all required behavior with zero gaps and zero stubs. Use `no_std` and forbid unsafe code in applets and engines. Extend that rule to dependencies and the platform runtime, subject to the exceptions below. Keep the code as small as possible while meeting these requirements.
3. Design for multithreaded execution, compact code, and high performance.
4. Support both ARM64 (AArch64) and x86_64 Linux.
5. Ship one static Rustbox multicall executable. Share the platform runtime, keep distinct engines separate in source, and expose applet names through dispatch or installation links. Retain the standalone Flex and Bison binaries for generator qualification.

### Allocation exception

Rustbox may use the Rust toolchain’s `alloc` crate through safe APIs such as `Vec`, `Box`, `String`, and `BTreeMap`. The exception covers their underlying `core` and `alloc` implementations and the global allocator operations needed to obtain, resize, and release memory. Identify the allocator backend and toolchain version when qualifying a shipped binary.

### Linux ABI exception for Flex, Bison and nm

The two standalone generators may use a small, audited Linux platform layer for process entry, native byte arguments, descriptor and filesystem operations, privilege confinement, and exit. The production multicall may reuse this boundary for Flex, Bison and read-only ELF symbol inspection with nm. Keep these ABI contracts inside the platform crates. Applet and engine code must remain `no_std` with `#![forbid(unsafe_code)]` on both architectures.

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

Build the standalone test executables with `cargo build --locked --release -p rustbox-generator-abi --bins --target <triple>`. Both `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` use the static musl startup and POSIX allocator supplied by the Rust target. The qualified compiler is Rust 1.99.0. Generation requires Linux with Landlock ABI 3 or newer and seccomp filters. Each process is limited to 64 MiB of grammar input, 512 MiB of address space and 120 seconds of CPU time. Flex also limits the generated automata to 65,536 states in total.

Run `sh tests/kconfig-generators.sh LINUX_SOURCE BISON_EXE FLEX_EXE` on each target. Linux 6.12 Kconfig passed the GNU defconfig comparison and all 16 upstream tests on both. The Rustbox generators also build the Linux 6.12 device-tree compiler and module symbol-version generator. The host-tool regression checks cover nested device-tree input, byte arrays, overlays, source diagnostics, and checksums for typedef and `typeof` exports. The output-lock proof and TLC model under `proofs/` cover lock ordering. The proof assumes that every lock dependency increases in rank. Proving the generator logic also requires a specification for the supported grammar language, proofs of scanner and parser construction, and a link from those proofs to the Rust implementation and the emitted C runtime. Lean also checks stack indexing for semantic actions and the language equivalence of bounded scanner repetition. For each kernel scanner, `tests/scanner-equivalence.py CANDIDATE_C FLEX_REFERENCE_C` decodes the emitted tables and runs the Lean checker on a Flex 2.6.4 reference generated with `-8 -Cf`. The theorem establishes equal labels for explicitly declared byte rules after every finite byte string from the checked start conditions. The comparison maps the implicit default and absence of an explicit match to zero. This covers the automata. Emitted C actions, pushback and EOF handling have separate runtime tests. General generator conformance and the correspondence between the implementation and the models remain open.

Qualify a complete Linux kernel build on both x86_64 and AArch64 before advancing to glibc, GCC, binutils or other command families. Run `sh tests/kernel-build.sh LINUX_SOURCE ARCH BISON_EXE FLEX_EXE NEW_OUTPUT_DIR` with the Rustbox generators and a fresh output tree on each target. Require a linked kernel image, built modules with symbol versions, all three generated grammar pairs, and compiled device trees on AArch64. Record the kernel version, configuration, compiler and other host tools used. This gate qualifies the generators in Kbuild. Qualifying the Rust-only rootfs also requires running that build with the intended rootfs tool providers. Linux workload behavior defines acceptance. Reference tool comparisons provide differential evidence.

Linux 6.12.0 passed this gate with the generators built from `f2e04e13`. Both builds used the architecture's upstream default configuration with `OF`, `MODULES` and `MODVERSIONS` enabled. The AArch64 build also produced 1,191 device-tree blobs.

| Target | Host compiler | Make | Built modules | Kernel image SHA-256 |
| --- | --- | --- | ---: | --- |
| x86_64 | Ubuntu GCC 13.3.0 | 4.3 | 9 | `af36100d7cc1815b3d49a87e0d0cecb6d52986d9f3e61667c639be72dd6946a1` |
| AArch64 | Debian GCC 14.2.0 | 4.4.1 | 1,309 | `c93034b4d9cbe1946ad5370407b8035d59458502ce4b48fed1bed0db11e77a5b` |
