# Rustbox implementation and verification plan

Rustbox targets x86_64 and AArch64 Linux. The release format requires one static multicall for each architecture. The executable must build the Linux kernel, glibc, GCC and binutils and pass at least 99% of a published modern server and desktop workload corpus. The installed-size target is below 1,000,000 bytes for the complete stripped static executable. The interim release ceiling is 5,300,000 bytes. Bash and Make are external. Identify the seed compiler, assembler, linker, headers and libraries in each bootstrap recipe. Trace every executed program so that an accidental host utility cannot satisfy a Rustbox requirement.

| Requirement | Implementation | Acceptance evidence |
| --- | --- | --- |
| First principles | Derive each contract from real build recipes and modern Linux interfaces. Specify inputs, outputs, errors, limits and side effects. Implement a shared byte-oriented engine and a thin CLI. | Invoke the public applet and use its output with an independent consumer. Record intentional differences from an oracle. |
| Zero stubs and holes | Inventory reachable options, aliases and fallbacks. Exercise success, failure, partial I/O and retries. Track ignored options, fabricated results and missing tools as gaps. | Every claimed operation has a production caller and an observable test. A deliberately disabled implementation fails the test. |
| 99% workload support | Freeze source versions, configurations, workloads and weighting before scoring. Retain failures and skipped cases in the denominator. | Require all four clean source builds. Report server and desktop results separately. A claim about real-world frequency requires representative usage data. |
| Compact safe Rust | Keep engines in shared no_std crates with borrowed bytes and checked arithmetic. Inventory std linkage, foreign code, raw pointers and the entry, allocator and syscall boundary. Remove duplication after checking behavior. | Build with warnings as errors. Inspect the release ELF for an interpreter and dynamic dependencies. Report safe-code and boundary counts separately, production lines, stripped bytes and peak memory. |
| Parallel performance | Profile the critical path with one and multiple build jobs. For independent work, use bounded workers and deterministic output where the measurements justify them. | Record CPU, input, wall time, throughput and peak RSS. Vary scheduling, queue capacity, cancellation and worker errors. Check results against single-worker execution. |
| Lean verification | Specify each engine, including finite-width overflow, errors and termination. Bind theorems to production Rust through checked extraction or verified refinement. Track uncovered functions and external assumptions. | Lean checks theorems without placeholders. Execute shared boundary vectors. Distinguish model proofs, machine-checked implementation correspondence and trusted OS interfaces in the coverage report. |
| Fuzzing and race detection | Differentially exercise public applets using independent tools and consumers. Run AFL++ on instrumented production logic, ASan on supported builds, Valgrind on Linux and UBSan on applicable native code. Specify concurrent protocols in TLA+ and explore their interleavings with TLC. | Retain commands, seeds, target, instrumentation scope, case or state counts and minimized failures. Verify that TLC detects a deliberately broken model. Record skipped and failed checks. |

## Delivery order

1. Measure an exact revision. Pin the inputs and trace independent reference runs of the four builds. Record source size, stripped ELF size, memory and throughput.
2. Replay configure probes and build steps with Rustbox first in the tool path. Cover text pipelines, installation, archives, symbol indexing, parser generation, compression and HTTPS. Fix the first observed failure in each shared engine and retain the workload as a regression.
3. Run all four clean builds. Boot the kernel in a VM, run a program against the built glibc, compile it with the built GCC, and assemble, link and inspect it with the built binutils. Exercise parallel and incremental rebuilds. Record tool traces and artifact identities.
4. Expand the server and desktop suites across file management, text processing, storage, permissions, networking and package workflows. Use disposable Linux environments for stateful cases. Publish the corpus provenance, individual failures and coverage by workload family.
5. Apply the proof, fuzzing and performance gates with each change. Before release, repeat workspace, freestanding, POSIX, policy and isolated-profile checks from clean source. Publish the measured matrix and open gaps with the coverage score.

The first regression is a native ELF library containing a compiler-generated object with only local symbols. Rustbox must produce a zero-entry archive index that the GNU linker accepts. Thin archives and compiler-plugin LTO require separate workloads.

## Applet verification record

The manifest supplies the queue of 190 applets. The inventory at `1c116837` classifies 20 as Tier 1 by module and 170 as partial engines. All 190 have dispatch entries. Zero have passed every requirement on both release architectures. The separate `ginstall` dispatch alias uses the `install` policy.

| Requirement | `uname` and `arch` |
| --- | --- |
| First principles | Read the running kernel's five byte-oriented UTS fields. On Linux, `setarch linux32 arch` reports `i686` from the same x86-64 executable. |
| Reachable failures | The hosted Linux/macOS backend now queries the OS. An injected kernel error and closed or full stdout produce a diagnostic and nonzero status. Freestanding startup reserves all three closed descriptors while preserving I/O failure. |
| Workload coverage | The Linux 6.12 Kbuild architecture probe executed the multicall `uname -m`. Compare clean `defconfig` outputs with `sh tests/uname_kbuild.sh LINUX_SOURCE PATH_TO_RUSTBOX`. This tests one stage of one build. |
| Compact safe Rust | The release gate checks the x86-64 multicall ELF for an interpreter and dynamic dependencies. The shared startup, allocation and syscall code remains in the ABI crates. |
| Parallel performance | Each query makes one kernel call and owns its output. On a 16-vCPU QEMU guest, 128 launches of the multicall took 1.63 s with one launcher and 0.57 s with four for `uname -m`. Peak child RSS was 3,328 KiB. |
| Lean | `proofs/RustboxCore/Uname.lean` proves terminated, unterminated and length-bounded field decoding for arbitrary bytes. Rust exercises matching vectors. A checked Rust-to-Lean refinement and proofs of CLI selection and syscall behavior remain open. |
| Fuzzing and race checks | Seed 20261209 produced 1,538 Linux `uname` comparisons against GNU 9.12. The combined `arch/uname` suite ran 2,038 cases. AFL++ ran each production parser for 25 s with mock I/O (5,857 and 5,799 executions respectively, zero saved crashes or hangs). Hosted ASan and Linux Memcheck passed the identity checks. UBSan covered a native C oracle. TLC passed the five existing correct configurations and caught all four buggy configurations, including coverage of the shared allocator in the correct set. |

In the C locale, invalid short-option diagnostics escape nonprintable bytes. Darwin kernel identity checks use a clean environment. Valgrind 3.22 lacks support for the Linux Landlock and seccomp syscalls used here. Their enforcement is tested separately on the kernel. The four clean builds, server/desktop workload denominator and line-level implementation proofs remain open.

With all 190 manifest applets enabled, compressing the embedded Bison and Flex templates at build time reduced the stripped x86-64 multicall to 4,837,904 bytes. The templates are decoded individually with the existing bounded zlib reader. The binary still contains about 3.45 MB of machine code.

The compression regression checks five display aliases against their expansion-ratio limits. The Zstandard framed decoder still needs verification of its independent per-item size ceiling across all block types.

### Full multicall size and compatibility checkpoint

| Stripped x86-64 Linux musl release | Bytes |
| --- | ---: |
| Embedded templates compressed | 4,837,904 |
| Omit DWARF unwind tables from the panic-abort ELF | 4,322,200 |
| Share date, partition-table and filesystem-signature parsers | 4,139,048 |
| Correct tar block padding and enable LLVM machine outlining | 4,007,208 |
| Include timestamp, gzip, awk and shared storage-filter changes | 4,002,136 |
| Share stable index sorting across Bison, lsblk and lscpu | 3,984,584 |
| Share recursive directory entry sorting | 3,962,136 |
| Share in-memory and spill-run sorting in sort | 3,959,416 |
| Share cache-name sorting in lscpu | 3,956,872 |
| Sort lsblk partitions directly in their child index list | 3,951,784 |
| Enforce bzip2 item bounds and pack the 18 generator templates in 100 kB blocks | 3,895,400 |
| Simplify bzip2 bit reads and pack inverse BWT links with their output bytes | 3,895,256 |
| Restore Flex start-condition scopes, nested rules and embedded C blocks | 3,895,800 |
| Propagate bc halt through function calls and enclosing expressions | 3,896,008 |
| Render lsns directly from its ordered namespace map | 3,892,472 |
| Use one ordered map for pkgconf package discovery | 3,892,184 |
| Preserve path components in GNU archive member names | 3,892,232 |
| Answer the Kbuild XZ machine-version query | 3,893,224 |
| Correct x86 branch filtering on overlapping instructions | 3,893,240 |
| Evaluate AWK length subscripts once in binutils configure scripts | 3,894,120 |
| Order AWK arrays with mixed scalar types and subarrays | 3,894,520 |
| Sort borrowed AWK entries through the shared stable index sorter | 3,890,312 |
| Decode sed literal text used by BFD configure | 3,890,712 |
| Preserve escaped hyphens in Flex byte classes | 3,890,728 |
| Truncate regenerated Flex outputs and report write failures | 3,890,984 |
| Store sed UTF-8 transliterations inline | 3,890,376 |
| Construct Flex character classes in scanner order | 3,887,544 |
| Apply Flex case folding to literals and range endpoints before negation | 3,888,264 |

A clean build of commit `2181eb77` reproduced the 3,888,264-byte release byte for byte (SHA-256 `1247b54078ad07c21a77742d53a1005542422b2dee47dd124a07abc1cda4e431`). The executable lists all 190 manifest applets and passed all 53 POSIX probes. Removing the unwind tables limits DWARF stack walking in the release. The release has a non-executable stack, separate executable and writable segments, and no ELF interpreter or dynamic dependencies. The size target requires a further 2,888,265-byte reduction from that release.

On native AArch64 Linux, the AWK length revision passed 160 hosted applet tests. Earlier runs passed 72 core tests and both POSIX vector groups. The hosted multicall also reads all five UTS fields directly from the AArch64 kernel, including a 64-byte hostname containing 0xff. Injected syscall errors reach stderr and produce exit status 1. The freestanding cross-build stops at the missing AArch64 syscall backend. A production release also needs the architecture-specific process entry, signal ABI and seccomp policy verified on that kernel.

Independent XZ decoding recovered the kernel compressor input byte for byte. A Linux 6.12 32-bit x86 diagnostic image reached `start_kernel` and `kernel_init` under QEMU using the corrected XZ applet and an unmerged GNU thin-archive implementation. A separate x86_64 build with `CONFIG_X86_64=y` produced a 611,328-byte Linux 6.12 image (SHA-256 `41d94151f02a859daea9538be7be2b1407b27a5a68f9956a90761ce5fc26952c`). QEMU reached the same two functions at the addresses in its System.map. Both builds used multiple candidate executables.

The embedded Bison and Flex templates occupy 171,552 bytes, down from 227,741. An independent libbz2 reader recovered all 721,889 source bytes from the ELF. Decoding checks each template's exact length and checksums. Standalone bzip2 checks its output limit before each literal or run. For compressed tar archives the ratio applies to the whole archive and the item limit applies to each entry. The Lean model covers the run bound, bit-field extraction and packed inverse BWT row. AFL++ completed 552 executions of the bounded codec harness with no saved crashes or hangs. An independent reader comparison covered all nine compression levels, every end-marker bit position, concatenated members and randomized legacy blocks.

In a 14-run Linux timing comparison on small generator inputs, switching templates and updating the decoder increased median Bison time from 681.8 to 748.2 ms and Flex time from 174.3 to 185.3 ms. On the same host, checking a 2 MiB bzip2 file fell from 1,766.2 to 1,707.6 ms. The timings apply to these inputs.

The Linux 6.8 Kconfig scanner uses indented patterns in exclusive start-condition blocks. Omitting those patterns generated C that compiled and then jammed. After the Flex fix, Kbuild's 1,486-line `allnoconfig` matched the GNU-reference configuration. The test traces successful executions of both generators. On Linux 6.12 all 190 Rustbox applets were first on `PATH`, and the 1,370-line `tinyconfig` matched the host-tool result (SHA-256 `38859042159d4e0993559adf148674ed50ce97dc86558a93ed57d27bccbf009b`). The image build then exposed a trailing zero emitted by bc after `halt` inside a function. The corrected `timeconst.h` matches GNU bc at HZ 100, 250, 300 and 1000. Run `sh tests/kbuild_generators.sh LINUX_SOURCE RUSTBOX` to compare the generated configuration and time headers using a complete kernel source tree.

Binutils 2.42 uses AWK to expand configure substitutions. The old `length(a[++i])` evaluated the index twice and left literal placeholders in the Makefile. The repaired top-level Makefile matched the independent mawk result byte for byte. AFL++ ran 959 cases on an instrumented production AWK length workload with mock I/O and saved zero crashes or hangs.

The original AWK sort comparator could order two numbers numerically and compare each to a string lexically, forming a cycle. A 21-element case exposed a process exit during sorting. GNU gawk and an independent UBSan-instrumented C oracle matched Rustbox on 120 mixed arrays after the comparator fix. Lean proves that ordering by value class preserves totality and transitivity when the within-class comparisons have those properties. Refinement of the Rust numeric and byte comparisons remains open. Sorting indices then reduced the ELF by 4,208 bytes. The corrected index and record implementations had identical status and both output streams on 357 independent cases. GNU matched all 300 seeded mixed-scalar cases and 27 of 57 other cases. Open differences include custom comparators, tie ordering in some numeric modes, nested destination arrays and diagnostics.

Binutils 2.42 BFD configure uses a sed insertion to generate a shell fragment. Escaped quotes previously made that shell exit 2. The corrected fragment exits 0 and produces the same Makefile bytes as GNU sed 4.9. In 1,237 independent byte-level comparisons of literal commands, 635 prior mismatches became matches and all 491 previous matches held. Of the remaining 111 mismatches, 100 retained the previous result and 11 changed. All 162 hosted applet tests passed under ASan on macOS and on native AArch64 Linux. AFL++ ran 1,492 generated literal-command inputs through the production parser with mock I/O and saved zero crashes or hangs. Lean proves that one decoder write preserves every unread byte when the decoder has consumed at least one byte and its cursors are in bounds. The theorem covers the write invariant only. In the incremental binutils build, the resulting GNU assembler, archiver, ranlib, nm and objcopy produced an x86_64 object, indexed its symbol and extracted its expected machine-code byte. A clean build with the same release resolved some absolute paths to host utilities. Its execution trace recorded 98 invocations of the host grep and further invocations of uname, arch and file. Putting Rustbox first on PATH did not isolate this build.

The Flex scanner generated for GNU ld previously split the architecture name at its escaped hyphen. The 2.42 build completed, but its linker rejected its own default script. Regenerating the lexer with Rustbox fixed the link. The staged assembler, archive tools, linker and ELF reader then produced an x86_64 program that returned the expected status 37. Run `sh tests/binutils_link.sh BINUTILS_BUILD_DIRECTORY` on native Linux to repeat the default-link check. The test traces the compiler driver to verify it used the newly built linker. Across 95 legal Flex patterns, the generated scanners now agree with GNU on all 24,320 byte classifications, correcting 934 mismatches. Regenerating over an existing C file, header, table or backup report preserves the inode and hardlinks and removes stale trailing bytes. All four outputs reported errors for a directory, full device, readerless FIFO and injected close failure.

Flex now constructs character classes in the order used by its equivalence tables, with NUL last. This removed 44 lines and 2,832 ELF bytes. Against the previous Rustbox release, 44 generated C scanners and 20 external table files were byte-identical, and all 814,080 scanner byte classifications matched. The comparison with GNU Flex found 4,760 existing case-insensitive differences and 866 in the supplemental class-algebra tests. Lean proves orderedness and membership of the logical class-key sequence. The production generator matched the NUL, newline and uppercase-A vector. Across nine paired runs, median CPU seconds for generating the GNU ld lexer went from 1.424 to 1.362 and for the kernel Kconfig lexer from 0.684 to 0.691. AFL++ ran 23 instrumented generations with mock I/O and saved zero crashes or hangs.

The case-folding repair corrected 8,456 of 850,944 byte decisions compared with GNU Flex and introduced no new mismatches in that comparison. The remaining 3,780 decisions involve unions with negated operands. The repair also reproduces all 138 ambiguity warnings from that suite. Rustbox still omits 138 warnings about unreachable rules. On 78 additional syntax probes, Rustbox and GNU now return the same status in 50 cases. All 22 descending-range probes match GNU's entire diagnostic. An additional 24 multi-error probes all exit 1, with identical stderr in 12. Unsupported malformed POSIX class and chained-range forms remain open. A UBSan build of the generated scanner matched GNU on 16,384 bytes, and Memcheck reported zero errors running the Rustbox generator. Lean proves the opposite-case symmetry of ranges whose endpoints occupy the same ASCII case block. The staged GNU linker still links and runs the native program after regenerating its lexer with this release. AFL++ ran the instrumented generator 39 times using mock I/O and saved zero crashes or hangs. The release passed 2,656 of 2,846 broad differential cases. The 190 failures exercised four unavailable commands (base32, basenc, e2fsck and mke2fs). The separate gawk comparison passed 150 of 150.

The sed UTF-8 transliteration substitution saved 608 bytes. Output, status, diagnostics and tested in-place changes matched the previous implementation in 534 cases. Both matched GNU sed 4.9 in 383. A further 215 keys exercised invalid bytes and Unicode scalars. Lean proves distinct keys for distinct scalars and raw bytes. Across seven paired runs on each of two 4 MiB inputs, throughput increased 1.48× for six mapping entries and 5.07× for 64. Compiling 16,384 six-entry commands used 49.7% less peak memory, and a single 49,152-entry command used 56.4% less. Both hosted ASan and native AArch64 applet runs passed 163 tests. The x86_64 release matched GNU sed 4.10 built with UBSan on 192 UTF-8 transliterations, and Memcheck reported zero errors on a multibyte transliteration. AFL++ completed 1,409 executions against the production UTF-8 mapping code with mock I/O and saved zero crashes or hangs.

The namespace map orders lsns rows by inode and then type. Rendering directly from its filtered iterator preserved status and both output streams in 24 controlled Linux comparisons and three live procfs comparisons. Ten cases independently checked the expected rows. Lean proves that the filtered key sequence is unchanged by a subsequent stable inode sort, including ties.

Bison matched the previous executable on 12 grammar inputs, including generated files, and a generated C parser compiled and ran. Recursive directory tests exercised raw-byte filenames, archive member order and symlink handling. GNU sort comparisons covered stable ties, unique keys and multiple spill rounds. Device tests checked 94 partitions across three disks and both cache data sources in lscpu, each with 72 cache entries.

Lean proves permutation, orderedness and preservation of equal-key subsequences in the natural-number-key index sort model. Four shared vectors exercise Rust against the model. An AFL++ run on the Rust index sorter completed 2,449 executions with zero saved crashes or hangs. A separate 150 cases matched a UBSan-instrumented C ordering oracle. General refinement of the Rust sorter remains open.

Rustbox and GNU tar successfully read each other’s archives in 246 checks. The Lean model proves that signed fractional epoch normalization preserves the rounded value and yields nanoseconds in range. The Rust timestamp parser runs the corresponding vectors. Gzip list and test modes discard DEFLATE output while checking the checksum and expansion ratio. The legacy Unix compress decoder checks its expansion ratio after decoding, so its allocation bound remains open.

The differential suite passed 2,656 of 2,846 checks. It also exercises `base32`, `basenc`, `mke2fs`, and `e2fsck`, all absent from the current dispatch table. Keep those cases in the denominator.
