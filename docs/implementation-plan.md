# Rustbox implementation and verification plan

The target is a set of static Linux executables, packaged by working engine, that can build the Linux kernel, glibc, GCC and binutils and pass at least 99% of a published modern server and desktop workload corpus. Bash and Make are external. Identify the seed compiler, assembler, linker, headers and libraries in each bootstrap recipe. Trace every executed program so that an accidental host utility cannot satisfy a Rustbox requirement.

| Requirement | Implementation | Acceptance evidence |
| --- | --- | --- |
| First principles | Derive each contract from real build recipes and modern Linux interfaces. Specify inputs, outputs, errors, limits and side effects. Implement a shared byte-oriented engine and a thin CLI. | Invoke the public applet and use its output with an independent consumer. Record intentional differences from an oracle. |
| Zero stubs and holes | Inventory reachable options, aliases and fallbacks. Exercise success, failure, partial I/O and retries. Track ignored options, fabricated results and missing tools as gaps. | Every claimed operation has a production caller and an observable test. A deliberately disabled implementation fails the test. |
| 99% workload support | Freeze source versions, configurations, workloads and weighting before scoring. Retain failures and skipped cases in the denominator. | Require all four clean source builds. Report server and desktop results separately. A claim about real-world frequency requires representative usage data. |
| Compact safe Rust | Keep engines in shared no_std crates with borrowed bytes and checked arithmetic. Inventory std linkage, foreign code, raw pointers and the entry, allocator and syscall boundary. Remove duplication after checking behavior. | Build with warnings as errors. Inspect the release ELF for an interpreter and dynamic dependencies. Report safe-code and boundary counts separately, production lines, stripped bytes and peak memory. |
| Parallel performance | Profile the critical path with one and multiple build jobs. For independent work, use bounded workers and deterministic output where the measurements justify them. | Record CPU, input, wall time, throughput and peak RSS. Vary scheduling, queue capacity, cancellation and worker errors. Check results against single-worker execution. |
| Lean verification | Specify each engine, including finite-width overflow, errors and termination. Bind theorems to production Rust through checked extraction or verified refinement. Track uncovered functions and external assumptions. | Lean checks theorems without placeholders. Execute shared boundary vectors. Distinguish model proofs, machine-checked implementation correspondence and trusted OS interfaces in the coverage report. |
| Fuzzing and race detection | Differentially exercise public applets using independent tools and consumers. Run AFL++ on instrumented production logic, ASan on supported builds, Valgrind on Linux and UBSan on applicable native code. Specify concurrent protocols in TLA+ and explore their interleavings with TLC. | Retain commands, seeds, target, instrumentation scope, case or state counts and minimized failures. Verify that TLC detects a deliberately broken model. Record skipped and failed checks. |
| Engine packaging (rule 8) | Ship each independent implementation as its own static ELF. Install commands sharing a working engine as hard links to a small multicall. Keep syscall wrappers and common formatting in shared source. | Check exact command groups, hard-link identity, entry points, exit status, raw argument handling, and the selected policy on Linux. Record size per engine and total unique bytes. |

## Delivery order

1. Measure an exact revision. Pin the inputs and trace independent reference runs of the four builds. Record source size, stripped ELF size, memory and throughput.
2. Replay configure probes and build steps with Rustbox first in the tool path. Cover text pipelines, installation, archives, symbol indexing, parser generation, compression and HTTPS. Fix the first observed failure in each shared engine and retain the workload as a regression.
3. Run all four clean builds. Boot the kernel in a VM, run a program against the built glibc, compile it with the built GCC, and assemble, link and inspect it with the built binutils. Exercise parallel and incremental rebuilds. Record tool traces and artifact identities.
4. Expand the server and desktop suites across file management, text processing, storage, permissions, networking and package workflows. Use disposable Linux environments for stateful cases. Publish the corpus provenance, individual failures and coverage by workload family.
5. Apply the proof, fuzzing and performance gates with each change. Before release, repeat workspace, freestanding, POSIX, policy and isolated-profile checks from clean source. Publish the measured matrix and open gaps with the coverage score.

The first regression is a native ELF library containing a compiler-generated object with only local symbols. Rustbox must produce a zero-entry archive index that the GNU linker accepts. Thin archives and compiler-plugin LTO require separate workloads.

## Applet verification record

The manifest supplies the queue of 190 applets. Use `python3 scripts/build_standalone.py [APPLET ...]` to build the selected engines and `python3 tests/engine_binaries.py ENGINE_DIRECTORY REFERENCE_MULTICALL` on Linux to compare the full package. The existing release-attestation script covers only the compatibility ELF. The separate `ginstall` dispatch alias uses the `install` policy. An entry-point test counts toward packaging coverage. Scoring the seven engineering requirements also requires applet-specific workloads and evidence.

| Requirement | `uname` and `arch` |
| --- | --- |
| First principles | Read the running kernel's five byte-oriented UTS fields. On Linux, `setarch linux32 arch` reports `i686` from the same x86-64 executable. |
| Reachable failures | The hosted Linux/macOS backend now queries the OS. An injected kernel error and closed or full stdout produce a diagnostic and nonzero status. Freestanding startup reserves all three closed descriptors while preserving I/O failure. |
| Workload coverage | The Linux 6.12 Kbuild architecture probe executed the packaged `uname -m`. Compare clean `defconfig` outputs with `sh tests/uname_kbuild.sh LINUX_SOURCE PATH_TO_UNAME`. This tests one stage of one build. |
| Compact safe Rust | The static packager checks each x86-64 ELF for an interpreter and dynamic segment. The shared startup, allocation and syscall code remains in the ABI crates. |
| Parallel performance | Each query makes one kernel call and owns its output. On a 16-vCPU QEMU guest, 128 launches of the comparison multicall took 1.63 s with one launcher and 0.57 s with four for `uname -m`. Peak child RSS was 3,328 KiB. |
| Lean | `proofs/RustboxCore/Uname.lean` proves terminated, unterminated and length-bounded field decoding for arbitrary bytes. Rust exercises matching vectors. A checked Rust-to-Lean refinement and proofs of CLI selection and syscall behavior remain open. |
| Fuzzing and race checks | Seed 20261209 produced 1,538 Linux `uname` comparisons against GNU 9.12. The combined `arch/uname` suite ran 2,038 cases. AFL++ ran each production parser for 25 s with mock I/O (5,857 and 5,799 executions respectively, zero saved crashes or hangs). Hosted ASan and Linux Memcheck passed the identity checks. UBSan covered a native C oracle. TLC passed the five existing correct configurations and caught all four buggy configurations, including coverage of the shared allocator in the correct set. |

In the C locale, invalid short-option diagnostics escape nonprintable bytes. Darwin kernel identity checks use a clean environment. Valgrind 3.22 lacks support for the Linux Landlock and seccomp syscalls used here. Their enforcement is tested separately on the kernel. The four clean builds, server/desktop workload denominator and line-level implementation proofs remain open.


### Packaging results

The initial Linux x86-64 package exposes 191 command names on 149 distinct inodes. The Linux integration gate compares each command's help with the compatibility multicall using a bare name and an absolute invocation path. It also exercises renamed executables, alias-specific decompression ratios, damaged input and hard-link membership. A non-root execution check confirmed that clearing the execute bits on `arch` also prevents execution through its `uname` link.

`uname` and `arch` occupy 130,784 bytes together. Building the same source as two separate executables took 243,192 bytes. Static linking repeats common startup and OS code across independent engines. The complete package occupies about 25.8 MB of unique ELF contents, compared with about 5.3 MB for the compatibility multicall. These measurements count each inode once. The compression tests verify the ratio bound for five display aliases. The Zstandard framed decoder still needs verification and enforcement of the independent per-item size ceiling across all block types. Package-wide semantic coverage and clean-source release attestation for the engine set are pending.
