# Rustbox engine candidates and test results

The catalog records engine selections and open alternatives. The command inventory groups 36 categories and 33 subsections. The tables below group related operations so competing crates, adaptations, native implementations and external providers can be compared on the same workload. Flex and Bison already have a qualified Linux 6.12 Kbuild workload on x86_64 and AArch64. Bash, Make, rust-init and zpk-rs retain their documented roles. [Command inventory](../COMMAND-FAMILIES.md) · [Project goals and ABI exceptions](../GOAL.md)

## How to read the evidence

| Option label | What the label records |
| --- | --- |
| A | A specific crate/version/feature set passed the reported compiler screen on both targets. |
| B | A fork or feature change was proposed. Its safety contract, maintenance cost and resulting behavior still need testing. |
| C | A native Rust implementation is one possible design. Existing crates, forks and providers remain candidates. |
| EXT | An existing provider, comparison tool or deferred compatibility interface. The family row describes its role. |

The original survey reports 132 binary probes across 120 crate names using Rust 1.99.0, a freestanding panic handler and allocator, and a target compiler wrapper enforcing `-F unsafe_code` without Cargo's lint cap. Its worksheet includes the feature set, both architecture results and the recorded reason for each failure. The independent library screen tested 57 pinned configurations, of which 36 passed on both architectures. All 22 registry configurations in the original 24-entry shortlist also passed the independent screen. The other two are the vendored generator engines. The surveys have 25 matching crate/version/feature keys. Preserve each observation under its original probe method. [Original probe rows](catalog-probes.tsv) · [Independent probe rows](crate-screen.tsv)

Production candidates must meet the project's `no_std`, allocation and unsafe-code rules. The documented Linux ABI exception is scoped to the generators. Host tools using `std` can supply comparison results. The original uutils assessment flagged `std`, `clap` and OS wrappers in `uucore`. Its command behavior and individual components remain comparison options. The original survey's license preference (A2) favors permissive terms and considers separate packaging for GPL-3.0-or-later code. Record license constraints alongside technical results so candidates with different terms remain visible. The original tables use `su` for the survey count of self `unsafe` occurrences on disk. Dependency counts and source lines refer to the reported configuration and source snapshot. Neither measures installed bytes or proves that replacing a dependency preserves its contract.

## Workloads for comparison

| Priority | Options to compare | Test and comparison output |
| --- | --- | --- |
| 1. Linux kernel | Compare `elf 0.8.0` and other ELF readers against a binutils reference using `nm -n`, which Linux 6.12 actually pipes into `sed -f scripts/mksysmap`. The same reader could later serve `size`, `readelf` and module metadata. | Match symbol types, addresses, raw names, tie ordering and the entire generated `System.map` on both architectures. Compare installed-byte delta, peak memory and runtime. Archive indexes, thin archives, object rewriting and linking need separate evidence. [Kbuild caller](https://github.com/torvalds/linux/blob/v6.12/scripts/link-vmlinux.sh) · [elf 0.8.0](https://docs.rs/crate/elf/0.8.0) |
| 2. glibc | Establish the required awk and sed semantics from the chosen glibc release. Use `awk-rs` and uutils as language references. The tested `awk-rs` graph failed the lint. Evaluate Redox's `posix-regex` separately for BRE matching. | Reproduce generated files byte-for-byte, including workloads using `asorti`. Record the Python provider and separate build, tests and manual-generation requirements. GNU awk with MPFR is a test-suite consideration. [glibc prerequisites](https://sourceware.org/glibc/manual/latest/html_node/Tools-for-Compilation.html) · [awk-rs 0.2.0](https://docs.rs/crate/awk-rs/0.2.0) |
| 3. GCC | Inventory the release-tarball bootstrap separately from regenerating its sources. Test text, archive and ELF helpers consumed by the selected release. Keep the C++ bootstrap compiler, assembler, linker and arithmetic libraries explicit in the build environment. | Build the selected languages through the intended bootstrap stages. Compare generated sources and stage outputs. A Rust interpreter such as RustPython needs its own compatibility and footprint decision wherever Python is required. [GCC prerequisites](https://gcc.gnu.org/install/prerequisites.html) · [rustpython-vm 0.6.0](https://docs.rs/crate/rustpython-vm/0.6.0) |
| 4. binutils | Exercise release builds first. Where regeneration is required, use the POSIX utilities project and `m4-rs` as references on actual Autoconf input. The tested `m4-rs` and `m4-rs-core` graphs both failed the lint. Compare object readers for inspection. The tested `ar 0.9.0` pulls in `std`, leaving the Rustbox archive/index writer open. | Produce archives including long member names, thin members and the symbol index consumed by the real linker. Qualify assembler and linker behavior independently. [GNU ar](https://sourceware.org/binutils/docs/binutils/ar.html) · [POSIX utilities](https://github.com/rustcoreutils/posixutils-rs) · [m4-rs 0.1.5](https://docs.rs/crate/m4-rs/0.1.5) |
| Then daily Linux use | Rank by observed command invocations on representative server, desktop and workstation workloads. Reuse a common operation only where its observable behavior agrees. | Track workload success and the fraction of invocations covered. The upstream command list supplies names, aliases, builtins and provider interfaces. It provides no frequency distribution from which to infer 99% coverage. |

**Archive workload.** Exercise `ferrotape 0.1.1` for tar headers and incremental decoding. Its byte-oriented, caller-driven decoder fits pipes and readiness-driven I/O. `miniz_oxide 0.9.1` is one candidate for the separate DEFLATE layer. For applications that also need XZ and bzip2, compare the narrower libraries with a single feature-selected `compcol` build. Extraction policy and filesystem effects still belong to the caller. [ferrotape](https://docs.rs/ferrotape/0.1.1/ferrotape/) · [miniz_oxide 0.9.1](https://docs.rs/crate/miniz_oxide/0.9.1) · [crc 3.4.0](https://docs.rs/crate/crc/3.4.0)

## Workload evidence

**First ELF consumer.** The multicall uses the default-feature-free `elf 0.8.0` reader for `nm`. On the retained Linux 6.12 kernels, raw `LC_ALL=C nm -n` output and the filtered `System.map` matched byte for byte. The gate also checks the intermediate maps and feeds them into the built Kbuild `kallsyms` helper. Run `sh tests/kernel-nm.sh RUSTBOX LINUX_SOURCE KBUILD_OUTPUT` on each Linux architecture. [Gate](../tests/kernel-nm.sh) · [Engine](../crates/rustbox-core/src/symbols.rs)

| Linux host | Raw symbols | System.map entries | Stripped multicall | Added bytes | Peak RSS, Rustbox / GNU nm |
| --- | ---: | ---: | ---: | ---: | ---: |
| x86_64 | 216,177 | 175,653 | 336,672 B | 21,888 B | 56.9 / 130.0 MiB |
| AArch64 | 228,387 | 186,442 | 299,024 B | 18,704 B | 154.9 / 39.3 MiB |

The size baseline uses the same release profile and a multicall dispatching Flex and Bison. A warm three-run timing sample to `/dev/null` gave medians of 0.95 s and 1.40 s on the x86_64 VM, and 0.073 s and 0.053 s on the AArch64 VM, in Rustbox/GNU order. The current reader holds the complete input in memory. It bounds input at 256 MiB and formatted output at 128 MiB. This gate covers one ELF64 input with its regular symbol table, name or numeric ordering, and raw Unix names. Archive members, dynamic symbol versions and extended symbol section indices remain outside the qualified interface.

**ELF reader comparison.** In a host-only trial, `elf 0.8.0` (no defaults) and `object 0.41.1` (no defaults, `read_core,elf`) each matched LLVM readelf 23.1.2 for the name, address and size of every defined global function in the retained Linux 6.12 images: 63,604 on x86_64 and 27,315 on AArch64. The comparison sorted records and preserved duplicates. The project’s separate target compiler check passed for `elf` and failed on unsafe code in the `object` dependency graph on both targets. Changing one reference symbol size made the comparison fail. Repeat the host trial with `sh tests/elf-readers/check.sh X86_VMLINUX ARM_VMLINUX` and `llvm-readelf` on PATH. [Test](../tests/elf-readers/check.sh) · [Locked test dependencies](../tests/elf-readers/Cargo.lock)


The [compiler results](crate-screen.tsv) record 57 distinct pinned crate/version/feature configurations. **36 passed on both targets.** Each row used its own manifest with default features disabled and Rust 1.99.0. A freestanding library probe imported the candidate and defined a panic handler to detect linkage to `std` during `cargo check`. A rustc wrapper removed Cargo's lint cap and passed `-F unsafe_code` to target compilations. Independent controls importing `std` or declaring an unsafe function failed on each target. The table includes the root crate's declared license and, for passing rows, the resolved additional packages on Cargo's normal dependency edges.

- **ELF.** A host harness called `ElfBytes` with crate defaults disabled. It read the raw symbol names and addresses for `_stext`, `start_kernel` and `_end` from both retained kernel images. All six matched `llvm-nm`. The crate has zero normal dependencies in this configuration. [ELF reader](https://docs.rs/elf/0.8.0/elf/)
- **Tar.** A host harness fed the default-off `ferrotape` decoder at most 17 bytes per read. It returned the exact member names and the following member for independent GNU-longname, PAX-longname and non-UTF-8 ustar fixtures. Extraction confinement, sparse files and full release-archive compatibility remain to qualify. [Decoder](https://docs.rs/ferrotape/0.1.1/ferrotape/struct.Decoder.html)
- **Feature choice matters.** The tested LZMA/Lzip configuration of `lzma-rust2` passed, while enabling its XZ and encoder features failed the transitive lint. `xz4rust` passed with `no_unsafe,crc64,bcj,delta`. That profile omits its optional SHA-256 check. Compare `xz-native` with `portable` enabled for encoding and decoding. [Crate screen](crate-screen.tsv)
- **Shared codec trial.** With only `gzip,xz,bzip2` selected, `compcol 0.8.3` decoded independently compressed copies of a PAX archive in a host harness. For each format its capped API returned the expected bytes for both a single member and two concatenated members, and rejected a truncated stream and an output budget one byte below the expected size. This makes it a credible alternative to carrying three separate codecs. Encoding, sustained streaming memory use and comparative binary size still need measurement. [compcol](https://docs.rs/compcol/0.8.3/compcol/)

Before adoption, lock the selected feature graph, audit native/build inputs and raw pointers, and run a real consumer in a stripped static ELF on each architecture. Record installed-size delta, peak memory, throughput, command behavior and the relevant proof and fuzz coverage. The compiler screen covers active target Rust code under the selected configuration. Platform permissions, formal correctness, licensing of the full distribution and a measured smallest implementation remain separate decisions.

## Original 24 shortlisted compiler passes

The worksheet records 28 technical passes. The original survey listed 24 here and flagged four more for license review. Roles are the operations a crate might serve. Scope each result to the feature set shown.

| Family |Crate | Version | Screened features (`default-features = false`) | License | Runtime Deps | Reported source LOC | Role |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1. Build/Dev | **`redfa`** *(vendored)* | `0.0.3` | `[]` | MIT OR Apache-2.0 | 0 | 1,443 | Flex DFA engine |
| 1. Build/Dev | **`lilytub-lalr`** *(vendored)* | `0.1.17` | `[]` | **GPL-3.0-or-later** *(standalone `bison`)* | 0 | 1,030 | Bison LALR(1) engine |
| 1. Build/Dev | **`elf`** | `0.8.0` | `[]` | MIT/Apache-2.0 | 0 | 12,434 | ELF file inspection and shared metadata for module tooling |
| 2. Archives/Codecs | **`miniz_oxide`** | `0.9.1` | `["with-alloc"]` *(no `simd`)* | MIT OR Zlib OR Apache-2.0 | 1 (`adler2`) | 7,313 | DEFLATE (`gzip`, `zip`, `tar`, `kmod`) |
| 2. Archives/Codecs | **`crc`** | `3.4.0` | `[]` | MIT OR Apache-2.0 | 1 (`crc-catalog`) | 1,644 | CRC-16/32/64 (`cksum`, `gzip`, `zip`, `gpt`) |
| 2. Archives/Codecs | **`lzma-rust2`** | `0.26.0` | `["lzip", "encoder"]` *(no `xz`→`sha2`, no `optimization`)* | Apache-2.0 | 0 | 21,659 | LZMA/LZMA2/LZIP enc+dec (+ proposed XZ wrapper using `sha2-const`) |
| 2. Archives/Codecs | **`zrip`** | `0.8.35` | `["alloc"]` | MIT | 3 (`zrip-{core,decode,encode}`, all `#![forbid(unsafe_code)]`) | 26,822 total | Full Zstandard enc+dec (`zstd`, `tar`, `kmod`, `initramfs`) |
| 2. Archives/Codecs | **`lz4_flex`** | `0.14.2` | `["safe-encode", "safe-decode", "checked-decode"]` *(no `frame`)* | MIT | 0 | 4,835 | LZ4 block enc+dec (+ ~80 LOC LZ4 frame header) |
| 2. Archives/Codecs | **`rawzip`** | `0.5.3` | `[]` | MIT | 0 | 11,044 | ZIP reading at these features. The upstream writer requires `std`. |
| 2. Archives/Codecs | **`cpio_reader`** | `0.1.2` | `[]` | MIT OR Apache-2.0 | 1 | 496 | CPIO reading via UTF-8 member names. Compare a byte-preserving reader and a `newc` writer. |
| 3. Crypto/Hash | **`md5`** | `0.8.1` | `[]` | Apache-2.0 OR MIT | 0 | 447 | MD5 (`md5sum`) |
| 3. Crypto/Hash | **`sha2-const`** | `0.1.3` | `[]` | MIT OR Apache-2.0 | 0 | 771 | SHA-224/256/384/512 (`sha*sum`, XZ checksum) |
| 3. Crypto/Hash | **`sha2-const-stable`** | `0.1.0` | `[]` | MIT OR Apache-2.0 | 0 | 723 | Alternate SHA-2 implementation |
| 3. Encoding | **`base64`** | `0.23.1` | `["alloc"]` | MIT OR Apache-2.0 | 0 | 8,913 | Base64 (`base64`, `basenc`) |
| 3. Encoding | **`base32`** | `1.0.0-rc.1` | `[]` | MIT OR Apache-2.0 | 0 | 802 | Base32 (`base32`, `basenc`) |
| 3. Encoding | **`hex`** | `0.4.3` | `["alloc"]` | MIT OR Apache-2.0 | 0 | 689 | Base16/Hex (`base16`, `hex`, `basenc`) |
| 4. Text/Diff | **`similar`** | `3.2.1` | `[]` | Apache-2.0 | 0 | 15,329 | Diff engine (`diff`, `wdiff`, Myers/Patience/LCS) |
| 5. File/Info | **`infer`** | `0.22.0` | `[]` | MIT | 0 | 2,907 | Fast file-magic detection (`file`) |
| 6. Time/Sched | **`croner`** | `5.0.1` | `[]` | MIT | 0 | 8,300 | Cron expression engine (`crontab`) |
| 6. Time/NTP | **`sntpc`** | `0.11.0` | `[]` | MIT OR Apache-2.0 | 1 | 2,057 | SNTP client queries. Daemon behavior needs a separate test. |
| 8. Storage/Part | **`mbrman`** | `0.7.0` | `[]` | MIT OR Apache-2.0 | 0 | 3,126 | MBR partition tables (`fdisk`, `sfdisk`) |
| 8. Storage/FS | **`ext4-view`** | `1.0.0` | `[]` | MIT OR Apache-2.0 | 3 | 10,372 | Ext2/3/4 read-only (`dumpe2fs`, `e2label`, `blkid`, `virt-*`) |
| 9. Networking | **`simple-dns`** | `0.13.1` | `["alloc"]` | MIT | 1 | 9,453 | DNS & mDNS wire packet codec (`dig`, `host`, `nslookup`, `avahi-*`) |
| 10. VM/XML | **`xmlparser`** | `0.13.6` | `[]` | MIT/Apache-2.0 | 0 | 2,153 | Zero-copy XML tokenizer (`virsh`/`virt-xml`) |

The original A2 filter set aside four additional passing GPL-2.0-only configurations: `rs_md5 0.1.2`, `rs_sha1 0.1.3`, `rs_sha256 0.1.3` and `rs_sha512 0.1.3`. They remain recorded for license and packaging review.

## Proposed adaptations

The original survey identified the following possible changes. Each row describes an experiment on a fork. Any claim about correctness, performance or ease of maintenance requires its own evidence.

| Crate | Version | License | Self `unsafe` | Blocking `rustc -F unsafe_code` Hits | Adaptation to evaluate |
| --- | --- | --- | --- | --- | --- |
| **`diffy`** | `0.5.2` | MIT OR Apache-2.0 | **0** | `foldhash` | Replace `HashMap` with `BTreeMap` to evaluate 3-way `diff3` + `patch`. |
| **`pbz2-core`** | `0.2.0` | MIT | 2 | `bytemuck` (+ 2 self tokens) | Remove `bytemuck` + 2 slices to evaluate zero-alloc bzip2 enc+dec. |
| **`ext4plus`** | `0.1.0-rc.2` | MIT OR Apache-2.0 | **0** | `pin_project_lite` | Strip async feature to evaluate ext2/3/4 read+write (`ext4-view` fork). |
| **`gpt_disk_io`** | `0.17.0` | MIT OR Apache-2.0 | **0** | `bytemuck`, `ucs2` | Replace pod casts with `from_le_bytes`/`to_le_bytes` + safe UTF-16LE to evaluate GPT r/w. |
| **`pci-ids`** | `0.2.6` | MIT | **0** | `siphasher` (via `phf`) | Replace `phf` map with sorted slice binary search. |
| **`roxmltree`** | `0.21.2` | MIT OR Apache-2.0 | **0** | `memchr` | Replace `memchr` calls with safe slice scan (if DOM tree needed beyond `xmlparser`). |
| **`jaq-core`** | `3.1.2` | MIT | **0** | `dyn_clone`, `once_cell`, `typed_arena` | `jaq-core` itself has 0 `unsafe`; replace 3 utility dependencies for `jq`. |
| **`sha1_smol`** | `1.0.1` | BSD-3-Clause | 2 | `sha1_smol` (0 deps, 944 LOC) | Replace 2 `unsafe` lines (or write ~150 LOC native SHA-1). |
| **`hmac-sha256` / `hmac-sha512`** | `1.1.16` / `1.1.14` | ISC | 1 | self only (0 deps, ~1k LOC) | Compare each volatile/zeroization contract before changing it. A digest primitive such as `sha2-const` would still need an HMAC implementation. |
| **`anstyle`** | `1.0.15` | MIT OR Apache-2.0 | 1 | `anstyle` (0 deps, 1.6k LOC) | 1 `unsafe` line (ASCII UTF-8 cast) to evaluate. |
| **`psf2`** | `0.4.0` | MIT OR Apache-2.0 OR Zlib | 2 | `psf2` (0 deps, 400 LOC) | 2 `unsafe` lines to evaluate for console bitmap fonts. |
| **`data-encoding`** | `2.11.1` | MIT | 6 | `data_encoding` (0 deps, 2.8k LOC) | Trim 6 lines only if custom `basenc` alphabets needed beyond Tier-A `base64`/`base32`/`hex`. |
| **`der` / `x509-cert` / `cms`** | `0.8.3` / `0.3.1` / `0.3.0-rc.2` | Apache-2.0 OR MIT | 4 / **0** / **0** | `der`(4), `const_oid`, `flagset` | Shared PKI foundation for `openssl`/Secure Boot (`authenticode` also has `su=0`). |

## Options by workload

Packaging names in the tables are design proposals. Comparison cases below each table include alternatives from the independent review and the behavior that distinguishes them.

### 1. Build and Development (`flex`, `bison`, `m4`, `ar`, `nm`, `size`, `readelf`, `objdump`, `objcopy`, `ldd`, `fakeroot`)

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Scanner generator** (`flex`) | Standalone `flex` | **`redfa 0.0.3`** *(vendored)* | **A** | `PASS_STRICT_A1` (0 deps, 1.4k LOC). |
| **Parser generator** (`bison`) | Standalone `bison` | **`lilytub-lalr 0.1.17`** *(vendored)* | **A** | `PASS_STRICT_A1` (0 deps, 1.0k LOC, GPLv3+ in the generator `bison`). |
| **Parser-generator comparison** | No packaging decision | `oxidized-yacc 1.2.1` | Comparison only | Own source has no detected unsafe block, but it requires `std`, five direct crates, Rust 1.97, and 6,692 Rust source lines. Its stripped x86_64 static binary measured 1,113,152 bytes versus 229,152 bytes for Rustbox Bison. Its tests pass but do not compile and execute generated C. Its generated C failed the first Rustbox runtime-compatibility case because location references, `YYERROR`, and `yylloc` were not implemented. Several accepted directives are consumed without semantics. Retain as an LR/IELR/reporting reference, not as an automatic replacement. |
| **ELF & `ar`** (`ar`, `nm`, `size`, `ranlib`, `readelf`, `strip`, `objcopy`) | Multicall `rustbox-elf` | **`elf 0.8.0`** + native safe `ar` & ELF writer | **A/C** | `elf 0.8.0` `PASS_STRICT_A1` (0 deps, 12.4k LOC). `object 0.41.1` with defaults off and `read_core,elf` failed the transitive lint in `memchr 2.8.4` on both targets. See the host comparison above. |
| **Disassembly** (`objdump`) | Standalone `objdump` | **`yaxpeax-x86 2.2.1`** + **`yaxpeax-arm 0.5.0`** *(B/C)* | **B/C** | Both compile `no_std`, but failed A1 (`yaxpeax-x86`: `su=98` + `num_traits`; `yaxpeax-arm`: `su=9` + `num_traits`, `wyz`). Defer to Wave 2/3 or trim. |
| **Disassembly** (`objdump -d`) | Standalone in the full install, separately selectable by packagers | `binbun-disasm 0.1.0`, defaults off, `x86,aarch64` | Implemented for executable ELF sections | The four-crate decoder graph compiled for both musl targets without unsafe-code lint diagnostics. The stripped Rustbox objdump is 2,984,936 bytes on AArch64 and 4,654,528 bytes on x86_64. The Rust differential checks fixture instruction addresses and mnemonics against GNU, checks A64 inline data, and runs on a real kernel object on each target. x86 uses Intel syntax. Full GNU command and output compatibility remain open. |
| **Runtime library resolution** (`ldd`, `ldconfig`) | Proposed loader-facing tools | Target runtime loader and its library search/cache rules | Pending | The ELF reader supplies direct `DT_NEEDED` names. The loader resolves the transitive dependency tree. [Linux ldd manual](https://man7.org/linux/man-pages/man1/ldd.1.html) |
| **Debug information** (`addr2line`, `dwp`) | Candidate separate debug-tools group | Shared ELF input with a DWARF reader or writer | Pending | Address-to-source and debug packaging require DWARF semantics. [GNU addr2line](https://sourceware.org/binutils/docs/binutils/addr2line.html) |
| **Macro processor** (`m4`) | Standalone `m4` | Native `no_std` safe GNU `m4` engine | **C** | Could share `rustbox-re` for `regexp`/`patsubst`. |
| **External toolchain** (`git`, `perl`, `python3`, `make`, `gcc`, `g++`, `ld`, `ld.so`, `ldconfig`, `autoconf`, `automake`, `cmake`, `nasm`, `checkbashisms`, `fakeroot`) | External providers | — | **EXT** | Build-host possibilities. Only Bash and Make are designated external build tools in [GOAL.md Part 3.1](../GOAL.md#part-3--command-families-and-engine-selection). |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Build and development | Retain vendored redfa and lilytub-lalr for their qualified kernel grammars. The ELF test above covers the read-only case. Compare `posixutils-rs` for `bc` and m4 and `gix` for Git-specific needs. Git, Perl and Python remain explicit tooling decisions. | [Generator qualification](../GOAL.md) · [POSIX utilities](https://github.com/rustcoreutils/posixutils-rs) · [elf 0.8.0](https://docs.rs/crate/elf/0.8.0) · [gix 0.91.0](https://docs.rs/crate/gix/0.91.0) |

### 2. Archives & Compression (`gzip`, `bzip2`, `xz`, `lzma`, `lzip`, `zstd`, `lz4`, `lzop`, `tar`, `cpio`, `zip`, `7z`, `rar`, `cabextract`, `z*`/`bz*`/`xz*`)

| Format / Commands | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **DEFLATE / Gzip** (`gzip`, `gunzip`, `zcat`, `z*`) | `engine-deflate` | **`miniz_oxide 0.9.1`** (`with-alloc`) + **`crc 3.4.0`** | **A** | Both configurations passed. `crc32-v2 0.2.1` **FAILED** (defines a `#[global_allocator]` in a library!); `deflate`/`fdeflate` failed `no_std`. |
| **XZ / LZMA / LZMA2 / Lzip** (`xz`, `lzma`, `lzip`, `plzip`, `xz*`, `lz*`) | `engine-lzma` | **`lzma-rust2 0.26.0`** (`["lzip", "encoder"]`, 0 deps) + proposed XZ wrapper with **`sha2-const 0.1.3`** | **A/C** | `lzma-rust2` (`lzip`+`encoder`) `PASS_STRICT_A1`. Enabling its built-in `xz` feature pulled RustCrypto `sha2` (`hybrid_array`/`libc` unsafe) — an XZ adaptation using `sha2-const` would need its own compiler and format tests. `lzma-rs 0.3.0` failed `no_std`. |
| **Zstandard** (`zstd`, `unzstd`, `zstdcat`, `zstdless`) | `engine-zstd` | **`zrip 0.8.35`** (`alloc`) | **A** | `PASS_STRICT_A1` across all 4 `zrip*` crates (MIT, `#![forbid(unsafe_code)]`, encode+decode)! `ruzstd 0.9.1` failed (`su=39`). |
| **Bzip2** (`bzip2`, `bunzip2`, `bzcat`, `bzip2recover`, `bz*`) | `engine-bzip2` | **`pbz2-core 0.2.0`** *(trim `bytemuck` + 2 `unsafe`)* or native safe BWT+MTF+Huffman | **B/C** | `pbz2-core` compiled `no_std` (failed only on `bytemuck` + 2 tokens). `bzip2-rs 0.1.2` failed `no_std`. |
| **LZ4** (`lz4`) | `engine-lz4` | **`lz4_flex 0.14.2`** (`safe-encode`, `safe-decode`, `checked-decode`) + proposed frame support (original estimate ~80 LOC for the header) | **A/C** | Block codec `PASS_STRICT_A1` (0 deps). Its `frame` feature pulled `std`. |
| **ZIP** (`zip`, `unzip`) | `rustbox-zip` | **`rawzip 0.5.3`** | **A** | `PASS_STRICT_A1` (0 deps, 11k LOC, codec-agnostic). |
| **TAR & CPIO** (`tar`, `cpio`, `mkinitramfs`, `unmkinitramfs`, `lsinitrafs`) | `rustbox-archive` | **`cpio_reader 0.1.2`** (`PASS_STRICT_A1`) + native streaming `tar` r/w & `newc` `cpio` writer | **A/C** | `tar-no-std 0.6.0` failed (`log`, `num_traits`, `su=4`). |
| **7z, CAB, RAR, LZOP** (`7z`, `cabextract`, `unrar`, `lzop`) | Optional standalone | Possible native engines for later workloads | **C** | `sevenz-rust2 0.27.0`, `cab 0.6.0`, and `unrar-rs 0.16.11` (49 deps, `su=266`) all **failed `no_std`**. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Archives | Evaluate `ferrotape` for tar and `miniz_oxide` for DEFLATE. Compare `lz4_flex` for blocks, `zrip` for Zstandard and `lzma-rust2` for LZMA/Lzip. Qualify each frame and direction. `rawzip` passed the compile screen but its writer requires `std`. `cpio_reader` exposes member names as UTF-8 strings, leaving raw Unix names unsupported. Compare `compcol` with only the gzip, bzip2 and XZ codecs enabled, and `xz-native` in portable mode for full XZ. CAB, 7z and RAR still need format-specific choices. | [ferrotape 0.1.1](https://docs.rs/crate/ferrotape/0.1.1) · [miniz_oxide 0.9.1](https://docs.rs/crate/miniz_oxide/0.9.1) · [lz4_flex 0.14.2](https://docs.rs/crate/lz4_flex/0.14.2) · [zrip 0.8.35](https://docs.rs/crate/zrip/0.8.35) · [lzma-rust2 0.26.0](https://docs.rs/crate/lzma-rust2/0.26.0) · [rawzip 0.5.3](https://docs.rs/crate/rawzip/0.5.3) · [cpio_reader 0.1.2](https://docs.rs/crate/cpio_reader/0.1.2) · [compcol 0.8.3](https://docs.rs/crate/compcol/0.8.3) · [xz-native 1.2.0+xz.5.8.5](https://docs.rs/crate/xz-native/1.2.0+xz.5.8.5) |

### 3. Cryptography, Digests, Encoding, SSH & GPG

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Hashes & CRCs** (`md5sum`, `sha1sum`, `sha224sum`..`sha512sum`, `b2sum`, `cksum`, `sum`) | Multicall `rustbox-hash` | **`md5 0.8.1`** + **`sha2-const 0.1.3`** + **`crc 3.4.0`** + trimmed **`sha1_smol 1.0.1`** (`su=2`) + estimated native ~150 LOC BLAKE2b | **A/B/C** | RustCrypto 0.11 (`sha2`, `sha1`, `md-5`, `blake2`) failed A1 via `hybrid_array`/`libc`/`cmov`; `blake2b_simd`/`blake2-rfc` failed via `arrayvec`/`nodrop`; `chksum-*` failed `no_std`; `rs_sha*` is `GPL-2.0-only`. |
| **Base-N Encoding** (`base64`, `base32`, `base16`, `basenc`, `basez`, `hex`) | Multicall `rustbox-encode` | **`base64 0.23.1`** + **`base32 1.0.0-rc.1`** + **`hex 0.4.3`** | **A** | All three configurations passed with zero reported runtime dependencies. (`data-encoding` had `su=6`, `base64ct` had `su=4`.) |
| **PKI / X.509 / CMS / TLS Primitives** (`openssl`, `certutil`, `cmsutil`, `pk12util`) | `engine-pki` | Vendor & trim **`der`**(`su=4`) + **`x509-cert`**(`su=0`) + **`cms`**(`su=0`), or native ASN.1/PKI core | **B/C** | RustCrypto PKI/cipher crates (`aes`, `xts-mode`, `argon2`, `yescrypt`, `chacha20poly1305`, `ed25519-dalek`, `pkcs8`, `pem-rfc7468`) all compiled `no_std`, but pulled `hybrid_array`/`cmov`/`zeroize`/`const_oid`/`base64ct`/`libc` `unsafe`. |
| **SSH** (`ssh`, `sftp`, `ssh-keygen`, `ssh-agent`, `ssh-add`, `ssh-keyscan`) | `engine-ssh` | Vendor & trim **`sunset 0.6.0`** (`su=0`, 0BSD) + **`ssh-key 0.7.0`** (`su=0`) or native SSH2 core | **B/C** | Both `sunset` and `ssh-key` themselves have **0 `unsafe`** and compiled `no_std`, but pulled 38–41 deps containing `base64ct`/`cmov`/`hybrid_array`/`zeroize`/`libc`/`byteorder`. |
| **OpenPGP** (`gpg`, `gpgsm`, `gpgv`) | Standalone `gpg` | Native minimal OpenPGP verifier (Wave 3) | **C** | `pgp 0.22.0` (`rpgp`) pulled **118 deps** and **failed `no_std`**. |
| **Kernel Keyring** (`keyctl`, `request-key`, `keychain`) | `rustbox-keyctl` | Native `keyctl(2)` wrapper over `rustbox-sys` | **C** | Linux syscall interface. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Cryptography and encoding/decoding | Evaluate `sha2-const` for digest correctness and speed, `crc` for specified checksum variants, `base64`, stable `base32` and `hex` for encodings. `md5` serves legacy checksum compatibility. Check padding, accepted alphabets, streaming behavior and command-specific output against fixtures. | [sha2-const 0.1.3](https://docs.rs/crate/sha2-const/0.1.3) · [crc 3.4.0](https://docs.rs/crate/crc/3.4.0) · [base64 0.23.1](https://docs.rs/crate/base64/0.23.1) · [base32 0.5.1](https://docs.rs/crate/base32/0.5.1) · [hex 0.4.3](https://docs.rs/crate/hex/0.4.3) · [md5 0.8.1](https://docs.rs/crate/md5/0.8.1) |
| SSH and GPG | Compare `russh` for SSH transport, `ssh-key` for key formats, and `pgp` or Sequoia for OpenPGP. Qualification requires that crypto providers and key handling have qualified. SSH, SFTP, OpenPGP and HTTPS have different trust and protocol semantics. | [russh 0.66.1](https://docs.rs/crate/russh/0.66.1) · [ssh-key 0.7.0](https://docs.rs/crate/ssh-key/0.7.0) · [pgp 0.22.0](https://docs.rs/crate/pgp/0.22.0) · [sequoia-openpgp 2.6.0](https://docs.rs/crate/sequoia-openpgp/2.6.0) |

### 4. Text Manipulation, Diff/Patch, Regex & Structured Queries

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Diff & Patch** (`diff`, `diff3`, `sdiff`, `wdiff`, `patch`) | Multicall `rustbox-diff` | **`similar 3.2.1`** (`PASS_STRICT_A1`, 0 deps) + trimmed **`diffy 0.5.2`** (swap `foldhash` → `BTreeMap`) | **A/B** | `imara-diff 0.2.0` **failed `no_std`** (`panic_impl` conflict). |
| **Stream editor** (`sed`) | Standalone `sed` | **`rustbox-sedes 0.3.0`**, ported from `sedes-sed` | **A for the approved profile** | `no_std`, zero dependencies and `#![forbid(unsafe_code)]`. Both static Linux targets pass the Rust executable suite and byte-exact Linux 6.12 `scripts/mksysmap`. Script file I/O, shell execution, and in-place editing intentionally fail closed under the approved ABI scope. |
| **Regex and fields** | `sed` and `grep` share the byte matcher in one executable. Standalone AWK uses the Rustbox syntax frontend and the same ERE matcher. | `rustbox-sedes` BRE/ERE with literal search for grep `-F` | **A for the two tested syscall header recipes** | The Rust driver compares grep with GNU in the C locale on both targets. The checks cover whole-word BRE/ERE matches, C-locale NUL-bearing ELF probes, piped stdin aliases and the null device. Recursive search and additional locales remain open. [Executable tests](../tests/grep.rs) |
| **JSON Query** (`jq`) | Standalone `jq` | Trim **`jaq-core 3.1.2`** (`su=0`, 3 dependencies flagged by the survey) + safe JSON value/std layer | **B** | `jaq-core`/`jaq-std`/`jaq-json` all have `su=0` and compile `no_std`; `jaq-json` pulled 11 `unsafe` deps (`hashbrown`, `regex_automata`, `ryu`, `bytes`, etc.) — an adaptation could retain `jaq-core` and replace the runtime map/regex/float-fmt glue. |
| **Core Text Streams & Sorting** (`cat`..`sort`, `uniq`, `join`, `paste`, `tr`, `wc`, `cut`, `head`, `tail`, `cmp`, `comm`, `printf`, `numfmt`, `pr`, `ptx`) | Multicall `rustbox-text` | Native `no_std + alloc` byte-record & external merge-sort engine | **C** | Proposed differential comparison with `uutils` + GNU coreutils. |
| **Editors & Pagers** (`less`, `more`, `most`, `vi`, `ed`, `nano`) | `rustbox-pager`, `ed`, `vi` | Trim **`anstyle 1.0.15`** (`su=1`, 0 deps) + native `no_std` TUI buffer renderer over `rustbox-sys` | **B/C** | `ratatui 0.30.2` (`su=0`) compiled `no_std` but pulled 23 deps with 6 `unsafe` crates (`allocator_api2`, `castaway`, `either`, `foldhash`, `itoa`, `ryu`); `vte 0.15.0` pulled `arrayvec` + `memchr` (`su=5`). |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Text and text-file manipulation | Evaluate `similar` for sequence comparison on caller-supplied byte records. Its default-off algorithms passed. Enabling its `text,bytes` convenience interface failed the strict check. Use uutils for stream and sort semantics, `diffy` for patch behavior and `jaq-core` for JSON. Editors and pagers have different interactive state. | [similar 3.2.1](https://docs.rs/crate/similar/3.2.1) · [diffy 0.5.2](https://docs.rs/crate/diffy/0.5.2) · [jaq-core 3.1.2](https://docs.rs/crate/jaq-core/3.1.2) · [uutils](https://uutils.org/) |
| Regex and regex-like | `posix-regex 0.1.4` compiled with its `no_std` feature and `-Funsafe_code` for both Linux musl targets. Host probes on `aa` passed for the basic pattern `\(a\)\1` and the extended pattern `(a\|aa)`, with the latter capturing both bytes. Rustc warned about derived equality on character-class function pointers. Full capture, locale and GNU workload compatibility remain open. | [posix-regex source](https://docs.rs/crate/posix-regex/0.1.4/source/src/compile.rs) |
| Other matchers | `fancy-regex 0.19.2` supports backreferences and an optional leftmost-longest mode. With defaults disabled and `leftmost_longest` enabled, the two-target check reported active unsafe code in bit-vec, bit-set and regex-automata. `revera 0.2.1` offers POSIX ERE and a Lean model. Its published runtime uses std and unsafe pointer operations, accepts UTF-8, and excludes pattern backreferences. Keep both as comparison options. | [fancy-regex](https://docs.rs/fancy-regex/0.19.2/fancy_regex/) · [Revera](https://docs.rs/crate/revera/latest) |
| Integrated text processing | `itp-core 3.0.1` (AGPL-3.0-only) offers a shared text pipeline. Its grep engine uses an unsafe mmap and its sed file path reads UTF-8 strings. Tokio, Rayon, reqwest, memmap2 and regex are mandatory dependencies. Its sed argument translator handles a subset of sed commands and its awk parser accepts a simplified language. Retain as an architectural reference. | [ITP manifest](https://docs.rs/crate/itp-core/3.0.1/source/Cargo.toml) · [Compatibility layer](https://docs.rs/crate/itp-core/3.0.1/source/src/compat.rs) |

#### Published applets compared against build inputs

The first three candidates below were built from their published locks for both Linux musl targets using Rust 1.99.0, size optimization, fat LTO, one codegen unit, abort-on-panic and symbol stripping. Each ran unprivileged on both Linux hosts with `LC_ALL=C`. Sizes are standalone ELF bytes in x86_64 / AArch64 order. All three use `std`.

| Candidate | Executable comparison | Rustbox use |
| --- | --- | --- |
| [sedes-sed 0.3.0](https://docs.rs/crate/sedes-sed/0.3.0) | Upstream measured 618,664 / 534,136. The Rustbox port measures **268,032 / 241,376** and reproduces the retained Linux 6.12 System.map files byte-for-byte. | Selected upstream for standalone Rustbox sed. The port replaces `std` collections and `memchr`, removes unsafe profiling and signal/file-descriptor code, supplies confined streaming I/O, and corrects the twelve published behavior profiles. It remains deliberately narrower than unrestricted GNU sed because script file I/O, shell execution, and in-place edits are outside the approved security contract. |
| [sed-rs 2.0.0](https://docs.rs/crate/sed-rs/2.0.0) | 1,893,672 / 1,483,840. Matched both kernel maps. The same backreference exited 2. On FF 0A, `s/z/x/` produced empty output. | GNU-script comparison candidate. Its regex dependency lacks pattern backreferences. |
| [awk-rs 0.2.0](https://docs.rs/crate/awk-rs/0.2.0) | 1,904,896 / 1,503,336. The glibc 2.42 `scripts/abi-versions.awk` header on a small two-library Versions.all fixture matched GNU awk 5.3.2. For keys a and z, ordinary `asorti` agreed. With the third argument `"@ind_str_desc"`, awk-rs produced a,z and GNU produced z,a. | Interpreter and workload reference. The compiled interpreter uses unsafe lifetime erasure for the input reader. |
| [ripgrep 16.0.0](https://docs.rs/crate/ripgrep/16.0.0) | Host release CLI probe. The default matcher rejected `^(a)\1$`. | Standalone recursive search and parallel traversal reference. The CLI uses std and an unsafe mmap selection call. Its PCRE2 feature adds a native engine. |


### 5. File, Directory, Metadata, Info & Permissions

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **File & Directory Ops** (`ls`, `cp`, `mv`, `rm`, `find`, `ln`, `stat`, `install`, `chmod`, `chown`, `xargs`, `dd`, `du`, `df`, `split`, `shred`, `truncate`, `flock`, `od`, `hexdump`, `xxd`) | `rustbox-fs`, `rustbox-bytes`, `rustbox-acl` | Native `no_std` engines over `*at(2)`/`getdents64`/`copy_file_range` in `rustbox-sys` | **C** | Proposed comparison with `uutils` + GNU coreutils + `findutils`. Bash owns `cd`/`pushd`/`popd`/`dirs`/`umask`. |
| **File Identification** (`file`) | Standalone `file` | **`infer 0.22.0`** (`PASS_STRICT_A1`, 0 deps) + native safe ELF/script/magic rules | **A/C** | `pure-magic 0.5.2` pulled **47 deps** and **failed `no_std`**. |
| **ISO 9660 & Windows Resources** (`isoinfo`, `isosize`, `isodump`, `isovfy`, `genisoimage`, `wrestool`, `icotool`) | `rustbox-iso` | Native safe ISO9660/PE-rsrc/ICO parsers (or trim `iso9660-rs 1.0.2`: `bytemuck`, `ucs2`, `su=10`) | **B/C** | `ico 0.6.0` **failed `no_std`** (12 deps). |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| File and directory operations | Compare uutils coreutils for copy, move, install and links, and findutils for tree predicates. Prefer shared descriptor-relative traversal for Rustbox. Preserve raw paths, symlink behavior, permissions and exit status. Bash owns directory-stack changes. | [uutils coreutils](https://uutils.org/coreutils/) · [findutils 0.11.0](https://docs.rs/crate/findutils/0.11.0) · [rustix 1.1.6](https://docs.rs/crate/rustix/1.1.6) |
| File info and manipulation | Evaluate `infer` for signature detection and `elf` for ELF inspection. Compare magic coverage against `file`. Byte dumps, locking, ISO images and initramfs handling need separate operations. | [infer 0.22.0](https://docs.rs/crate/infer/0.22.0) · [elf 0.8.0](https://docs.rs/crate/elf/0.8.0) · [hex 0.4.3](https://docs.rs/crate/hex/0.4.3) |
| File permissions and ownership | Compare uutils mode parsing and its ACL project. Keep symbolic modes, ACL entries and inode flags distinct. Actual permission changes require a Linux interface. The documented ABI exception currently covers Flex and Bison only. | [uutils ACL](https://uutils.org/acl/) · [rustix 1.1.6](https://docs.rs/crate/rustix/1.1.6) |

### 6. Users, Groups, Terminal, Shell, Process, System Info, Time & Logs

| Family / Commands | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Users & Groups** (`passwd`, `useradd`, `su`, `sudo`, `id`, `whoami`, `w`, `who`, `vipw`, `visudo`) | `rustbox-accounts` (isolated by privilege) | Native safe `/etc/{passwd,shadow,group}` engine + safe KDF (SHA-512-crypt via `sha2-const`, native safe Argon2/Yescrypt) | **C** | RustCrypto `argon2`/`yescrypt` pulled `hybrid_array`/`cmov`/`base64ct`/`libc` `unsafe`. |
| **Terminal & Shell Helpers** (`env`, `printenv`, `which`, `xargs`, `tty`, `stty`, `clear`, `tput`, `tic`, `infocmp`, `script`, `agetty`, `setfont`, `chvt`) | `rustbox-term`, `rustbox-env` | Trim **`anstyle 1.0.15`** (`su=1`) + **`psf2 0.4.0`** (`su=2`) + native terminfo/termios over `rustbox-sys` | **B/C** | `vte 0.15.0` failed (`arrayvec`, `memchr`, `su=5`). Bash supplies its builtins. Test the required `sh` behavior. |
| **Process Info & Control** (`ps`, `pstree`, `pmap`, `lsof`, `fuser`, `kill`, `pkill`, `top`, `htop`, `watch`, `time`, `chroot`, `nsenter`, `unshare`, `timeout`, `strace`, `at`) | `rustbox-proc` + isolated privileged wrappers | Native `/proc` snapshot engine over `rustbox-sys` | **C** | Proposed dependency and safety targets. |
| **System Info & Scheduling** (`uname`, `hostname`, `free`, `vmstat`, `sysctl`, `crontab`, `sar`, `atop`) | `rustbox-sysinfo` | **`croner 5.0.1`** (`PASS_STRICT_A1`, 0 deps) + native `/proc` & `/sys` readers | **A/C** | `croner` passed strict A1 cleanly. |
| **Time, Date & NTP** (`date`, `hwclock`, `uptime`, `cal`, `ncal`, `ntpd`, `ntpq`, `ntpdig`) | `rustbox-time`, `rustbox-ntp` | **`sntpc 0.11.0`** (`PASS_STRICT_A1`, 1 dep) + native safe TZif + civil calendar + `strftime` | **A/C** | Both `jiff` and `time` contain internal `unsafe`. |
| **Logs** (`dmesg`, `logger`, `logrotate`, `savelog`, `utmpdump`, `lnav`) | `rustbox-logs` | Native `/dev/kmsg` & RFC 5424 syslog over `rustbox-sys`; service logs via **`rust-init`** | **C** | `syslog_loose 0.24.0` **failed `no_std`**. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Users and groups | Compare uutils shadow and `uzers`. Separate read-only passwd/group lookup from NSS behavior, credentials and locked multi-file updates. | [uutils shadow](https://uutils.org/shadow/) · [uzers 0.12.2](https://docs.rs/crate/uzers/0.12.2) |
| Terminal and shell | Compare `terminfo` for capability data and `crossterm` for terminal I/O. Bash owns parent-shell state, job control and builtins. A zsh compatibility requirement would need its own consumer. | [terminfo 0.9.0](https://docs.rs/crate/terminfo/0.9.0) · [crossterm 0.29.0](https://docs.rs/crate/crossterm/0.29.0) |
| Process info and management | Compare `procfs-core 0.18.0` for procfs records and uutils procps for output. The crate pulled in `std` in the default-off probe. PID selection, signaling and privilege changes have distinct race and authorization requirements. | [procfs-core 0.18.0](https://docs.rs/crate/procfs-core/0.18.0) · [uutils procps](https://uutils.org/procps/) |
| System info, time/date and logs | Evaluate `croner` for schedules and `sntpc` for SNTP client queries. Time zones, clock discipline, log rotation and kernel log reads remain separate. Use `jiff` and `syslog_loose` as behavior references. | [croner 5.0.1](https://docs.rs/crate/croner/5.0.1) · [sntpc 0.11.0](https://docs.rs/crate/sntpc/0.11.0) · [jiff 1.1.1](https://docs.rs/crate/jiff/1.1.1) · [syslog_loose 0.24.0](https://docs.rs/crate/syslog_loose/0.24.0) |

### 7. Kernel Modules, Hardware Info & Power Management

| Family / Commands | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Module Management** (`kmod`, `lsmod`, `modinfo`, `insmod`, `modprobe`, `rmmod`, `depmod`) | Multicall `rustbox-kmod` | **`elf 0.8.0`** + **`miniz_oxide`** + **`lzma-rust2`** + **`zrip`** (all `PASS_STRICT_A1`.) | **A** | Compiler passes apply to the listed configurations. Check each compressed module format. Loading or unloading via `finit_module`/`delete_module` would require a qualified Linux ABI extension. |
| **Hardware & Power** (`nproc`, `lscpu`, `lspci`, `lsusb`, `lsmem`, `lsscsi`, `dmidecode`, `acpi`, `hdparm`, `rfkill`, `iostat`, `wdctl`, `upower`, `powertop`, `tlp`) | `rustbox-hw`, `rustbox-dmi`, `rustbox-power` | Trim **`pci-ids 0.2.6`** (`su=0`, swap `siphasher`) + native `/sys`, SMBIOS (`/sys/firmware/dmi/tables/`), ACPI & `uevent` readers | **B/C** | `usb-ids 1.2026.6` failed `no_std`; `dmidecode 1.0.2` failed via `uuid` (`su=2`); `acpi 7.0.0-pre2` failed (`su=150`, `log`, `pci_types`). |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Hardware info and power management | Compare `pci-ids` for ID lookup, `smbios-lib` for firmware records and `battery` for power readings. Use sysfs fixtures from both architectures. Inventory reads, firmware writes and power policy require separate decisions. | [pci-ids 0.2.6](https://docs.rs/crate/pci-ids/0.2.6) · [smbios-lib 0.9.4](https://docs.rs/crate/smbios-lib/0.9.4) · [battery 0.7.8](https://docs.rs/crate/battery/0.7.8) |
| Module management | Evaluate the ELF reader for module sections, plus the exact codec used by the selected modules. Test metadata, dependency resolution and versioning separately from privileged loading. The default-off LZMA configuration below does not expose an XZ reader. | [elf 0.8.0](https://docs.rs/crate/elf/0.8.0) · [miniz_oxide 0.9.1](https://docs.rs/crate/miniz_oxide/0.9.1) · [zrip 0.8.35](https://docs.rs/crate/zrip/0.8.35) |

### 8. Storage, Filesystems, Partitions, FUSE3, NTFS, LVM & Cryptsetup

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Mount, Block, Loop, Swap, Trim** (`mount`, `umount`, `findmnt`, `lsblk`, `blkid`, `losetup`, `wipefs`, `fstrim`, `fsfreeze`, `swapon`, `swapoff`, `mkswap`, `zramctl`) | `rustbox-storage` | Native `/proc/self/mountinfo` + superblock prober over `rustbox-sys` | **C** | Reuses `mbrman`, `ext4-view`, and safe GPT/FS readers. |
| **Partition Tables** (`fdisk`, `sfdisk`, `cfdisk`, `parted`, `partx`) | `rustbox-part` | **`mbrman 0.7.0`** (`PASS_STRICT_A1`, 0 deps) + trimmed **`gpt_disk_io 0.17.0`** (`su=0`, strip `bytemuck`/`ucs2`) | **A/B** | MBR passed its compiler screen. Check the proposed GPT adaptation independently. |
| **Ext2/3/4, FAT, NTFS** (`dumpe2fs`, `e2label`, `e2fsck`, `mke2fs`, `ntfs*`, `fat*`) | `rustbox-ext4`, `rustbox-fat`, `rustbox-ntfs` | **`ext4-view 1.0.0`** (`PASS_STRICT_A1`, 3 deps) + trimmed **`ext4plus 0.1.0-rc.2`** (`su=0`, strip `pin_project_lite`) + native safe FAT/NTFS readers | **A/B/C** | `fatfs 0.3.6` failed `no_std` (broken `core_io`); `embedded-sdmmc 0.10.0` failed (`arbitrary_int`/`byteorder`/`stable_deref_trait`, `su=8`); `ntfs 0.4.0` (`su=0`) failed on 5 unsafe deps (`array_init`, `arrayvec`, `bytemuck`, `byteorder`, `widestring`). |
| **FUSE3, LUKS & LVM** (`fusermount3`, `cryptsetup`, `pvs`/`vgs`/`lvs`) | `rustbox-fuse`, `rustbox-luks`, `rustbox-lvm` | Native `/dev/fuse`, LUKS1/2 header + dm-ioctl, and LVM2 metadata engines over `rustbox-sys` | **C** | `luks-core 0.2.0` (29 deps) **failed `no_std`**. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Storage and filesystems | Evaluate `mbrman` for MBR and `ext4-view` for read-only ext filesystems. Compare `gpt_disk_io` for GPT. Mount management, destructive writes, repair and resize remain distinct from reading. | [mbrman 0.7.0](https://docs.rs/crate/mbrman/0.7.0) · [ext4-view 1.0.0](https://docs.rs/crate/ext4-view/1.0.0) · [gpt_disk_io 0.17.0](https://docs.rs/crate/gpt_disk_io/0.17.0) |
| FUSE3, NTFS, LVM and cryptsetup | Compare `fuse3` for the filesystem protocol, `ntfs` for NTFS reading, `lvm2` for volume metadata and `devicemapper` for Linux control. The tested NTFS and LVM configurations failed the lint. LUKS header parsing, key management and activation remain open. | [fuse3 0.10.0](https://docs.rs/crate/fuse3/0.10.0) · [ntfs 0.4.0](https://docs.rs/crate/ntfs/0.4.0) · [lvm2 0.0.3](https://docs.rs/crate/lvm2/0.0.3) · [devicemapper 0.34.8](https://docs.rs/crate/devicemapper/0.34.8) · [cryptsetup](https://gitlab.com/cryptsetup/cryptsetup) |

### 9. Networking, Netlink, DNS, mDNS, Bluetooth & Remoting

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **DNS & mDNS** (`dig`, `mdig`, `host`, `nslookup`, `delv`, `whois`, `avahi-*`) | `rustbox-dns` | **`simple-dns 0.13.1`** (`alloc`, **1 dep**, MIT) | **A** | The tested configuration passed. Other candidates screened included `hickory-proto` (39 deps, 11 `unsafe`), `domain` (`su=264`, `jiff_core`/`octseq`), and `dns-protocol` (`memchr`). |
| **Netlink** (`ip`, `ss`, `tc`, `bridge`, `nft`, `iw`, `ethtool`, `conntrack`, `rtmon`) | Multicall `rustbox-netlink` | Native `no_std` safe Netlink TLV codec over `AF_NETLINK` in `rustbox-sys` | **C** | Proposed dependency and safety targets. Reference `netlink-packet-*` specs. |
| **Packet Inspection** (`ping`, `arping`, `traceroute`, `tcpdump`, `iftop`, `nc`) | `rustbox-pkt` | Native ~600 LOC safe L2–L4 (Eth/VLAN/ARP/IPv4/IPv6/ICMP/TCP/UDP) slice parser | **C** | `smoltcp 0.14.0` failed (`su=18`, `byteorder`, `stable_deref_trait`); `etherparse 0.21.1` failed (`su=434`, `arrayvec`). |
| **HTTPS / HTTP** (`curl`, `wget`) | `rustbox-fetch` | Native safe HTTP/1.1 + URL + TLS 1.3 (or vendor/trim `embedded-tls` core) | **C** | `embedded-tls 0.19.0` compiled `no_std` (`su=1`) but pulled 43 deps with 8 `unsafe` crates (`base16ct`, `byteorder`, `libc`, `portable_atomic`, `rand_core`, `stable_deref_trait`, `subtle`, `zeroize`). |
| **Bluetooth** (`bluetoothctl`, `btmon`, `hcitool`, `btmgmt`, `l2ping`) | `rustbox-bt` | Native safe HCI packet codec over Linux `AF_BLUETOOTH` in `rustbox-sys` | **C** | `bt-hci 0.11.0` (`su=59`, 16 deps) and `trouble-host 0.8.0` (`su=21`, 36 deps, 13 unsafe deps) failed the reported A1 screen. |
| **Delta Sync & Mail** (`rsync`, `rdiff-backup`, `mailq`/`rmail`) | Standalone tools | Native safe rolling-checksum delta & RFC 5322 MIME parser | **C** | `mail-parser 1.0.4` (`su=108`) **failed `no_std`**. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Networking, Wi-Fi, Bluetooth and mDNS | Evaluate `simple-dns` for DNS records shared with mDNS, and `ipnet` for prefixes. `dnssec-prover` is a separate proof-format candidate. Compare netlink route messages, wpa control, BlueZ and mDNS service discovery. DNS wire parsing alone cannot resolve, advertise or manage links. | [simple-dns 0.13.1](https://docs.rs/crate/simple-dns/0.13.1) · [ipnet 2.12.3](https://docs.rs/crate/ipnet/2.12.3) · [dnssec-prover 0.6.11](https://docs.rs/crate/dnssec-prover/0.6.11) · [netlink-packet-route 0.34.0](https://docs.rs/crate/netlink-packet-route/0.34.0) · [wpa-ctrl 0.4.0](https://docs.rs/crate/wpa-ctrl/0.4.0) · [bluer 0.17.4](https://docs.rs/crate/bluer/0.17.4) · [mdns-sd 0.22.1](https://docs.rs/crate/mdns-sd/0.22.1) |
| Remoting and file transfer | Evaluate HTTPS adoption pending a compatible certificate verifier, crypto provider, entropy and transport. Compare `ureq`/rustls as host references. Require hostname, trust-root, expiry, redirect and truncated-download checks on real source fetches. Evaluate rsync delta semantics separately. | [ureq 3.6.0](https://docs.rs/crate/ureq/3.6.0) · [rustls 0.23.48](https://docs.rs/crate/rustls/0.23.48) · [rustls-webpki 0.103.17](https://docs.rs/crate/rustls-webpki/0.103.17) · [rsync](https://rsync.samba.org/) |

### 10. Boot Management, Secure Boot, GRUB & Virtual Machines

| Sub-family | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **EFI & Secure Boot** (`efivar`, `efibootmgr`, `sbsign`, `sbverify`, `mokutil`, `efi-readvar`) | `rustbox-efi`, `rustbox-sboot` | Native `efivarfs` + trimmed **`authenticode 0.7.0`** (`su=0`) + trimmed `der`/`x509-cert`/`cms` | **B/C** | `authenticode` itself has `su=0` and compiles `no_std`, failing only on shared RustCrypto `base64ct`/`flagset`/`hybrid_array`/`zeroize`. |
| **Virtual Machine XML, Disks & TPM2** (`virsh`/`virt-xml`, `qemu-img`/`qemu-nbd`, `swtpm*`, `ovs-*`, `virt-inspector`) | Distinct protocol engines | **`xmlparser 0.13.6`** (`PASS_STRICT_A1`, 0 deps) + **`ext4-view 1.0.0`** + native safe QCOW2/NBD/TPM2 marshalers | **A/C** | `quick-xml 0.42.0` & `qcow2-rs 0.1.6` (68 deps) **failed `no_std`**; `roxmltree` failed on `memchr`; `tpm2-protocol 1.2.7` had `su=77` (0 deps). `qemu-system-*` is **EXT**. |
| **GRUB Host Tools** (`grub-*`) | `rustbox-grub` | Reuses `mbrman`, `ext4-view`, `elf`, `rustbox-efi` | **C / EXT** | Preboot `GRUB CLI` can be tested against an external bootloader in a VM. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Boot management and Secure Boot | Compare UEFI types and `authenticode` for PE signatures. EFI variable access, boot-order changes, trust databases and private-key signing require separate qualification. Reuse the archive engine for initramfs once raw names and output formats pass. | [uefi 0.42.0](https://docs.rs/crate/uefi/0.42.0) · [authenticode 0.7.0](https://docs.rs/crate/authenticode/0.7.0) · [cpio_reader 0.1.2](https://docs.rs/crate/cpio_reader/0.1.2) |
| GRUB host tools and GRUB CLI | Evaluate the preboot interpreter, loader, general, command-line, network and undocumented commands with the bootloader. Host-side disk/ELF inspection can reuse Rustbox readers. A matching command name in Linux establishes no preboot behavior. | [GRUB manual](https://www.gnu.org/software/grub/manual/grub/grub.html) · [elf 0.8.0](https://docs.rs/crate/elf/0.8.0) |
| Virtual machines and qemu-system | Evaluate emulation with the VM provider. `kvm-ioctls` is a host KVM interface. QEMU also supplies instruction emulation and a machine/device model. | [kvm-ioctls 0.25.1](https://docs.rs/crate/kvm-ioctls/0.25.1) · [QEMU](https://www.qemu.org/docs/master/system/introduction.html) |
| libvirt clients and virt-install | Evaluate `xmlparser` for tokenization. Compare `virt` for libvirt client behavior. Domain XML validation, provisioning and lifecycle actions need a libvirt-compatible provider. | [xmlparser 0.13.6](https://docs.rs/crate/xmlparser/0.13.6) · [virt 0.5.0](https://docs.rs/crate/virt/0.5.0) |
| qemu-utils, libguestfs and virt-p2v | Compare `qcow2-rs` for image structure. Reuse qualified partition and filesystem readers for inspection. NBD serving, guest modification and physical-to-virtual migration remain independent. | [qcow2-rs 0.1.6](https://docs.rs/crate/qcow2-rs/0.1.6) · [ext4-view 1.0.0](https://docs.rs/crate/ext4-view/1.0.0) · [libguestfs](https://libguestfs.org/) |
| swtpm and Open vSwitch | Compare `tpm2-protocol` for TPM messages and `ovsdb` for the OVS database. TPM emulation, OpenFlow and kernel datapaths each need their own provider. | [tpm2-protocol 1.2.7](https://docs.rs/crate/tpm2-protocol/1.2.7) · [ovsdb 0.0.6](https://docs.rs/crate/ovsdb/0.0.6) |

### 11. Security, Fonts, Keyboard, Clipboard, Audio, Graphics, Printing, Help/Roff & Misc

| Family / Commands | Possible packaging | Implementation options | Tier | Probe evidence or outstanding check |
| --- | --- | --- | --- | --- |
| **Security** (`capsh`, `getcap`, `setcap`, `auditctl`, `ausearch`, `aa-*`, `aide`, `pwgen`, `mcookie`) | Distinct kernel interfaces | Native safe caps/audit/AppArmor parsers + `rustbox-sys::getrandom` | **C** | `apparmor-policy 0.1.0` **failed `no_std`** (zero deps, `su=0` — a no_std port is a proposal). |
| **Fonts** (`fc-list`, `fc-match`, `fc-cache`, `fc-query`, `fc-scan`) | Multicall `rustbox-fc` | Native safe OpenType `name`/`OS/2`/`cmap` table parser (~400 LOC) or trim `read-fonts` | **B/C** | `read-fonts 0.47.0` (`su=0`, 86k LOC) compiled `no_std` with `libm` but failed on 5 unsafe deps (`bytemuck`, `libm`, `once_cell`, `smallvec`, `stable_deref_trait`). |
| **Keyboard & Console Fonts** (`loadkeys`, `dumpkeys`, `showkey`, `psf*`, `xkbcomp`, `setxkbmap`) | `rustbox-kbd`, `rustbox-xkb` | Trim **`psf2 0.4.0`** (`su=2`, 0 deps, 400 LOC) + native Linux console keymap & XKB parser | **B/C** | `kbvm 0.2.0` (61k LOC, 16 deps) **failed `no_std`**. |
| **Clipboard, Audio, Graphics, Printing** (`wl-copy`, `aplay`, `amidi`, `lp*`, `vulkaninfo`) | Distinct domain engines | Native safe Wayland wire, WAV RIFF, MIDI, IPP RFC 8010 over `rustbox-sys` | **C / EXT** | `midly 0.5.3` compiled `no_std` (0 deps) but had `su=14`. Vulkan/GLX ICDs remain **EXT**. |
| **Help & GNU roff** (`man`, `whatis`, `apropos`, `info`, `groff`, `nroff`) | `rustbox-roff` + `rustbox-pager` | Native safe `man`/`mdoc`/`nroff` renderer (reuses `miniz_oxide`/`lzma-rust2`/`zrip`) | **C** | `roff 1.1.1` (0 deps, 457 LOC, `su=0`) failed `no_std` only because it omits `#![no_std]` — a port for roff generation is a proposal |
| **Misc & Math** (`yes`, `seq`, `expr`, `factor`, `dc`, `uuidgen`, `progress`, `mt`, `getopt`, `test`, `sleep`, `true`, `false`) | `rustbox-math`, `rustbox-misc`, `rustbox-sh-ext` | Native safe `BigInt` (~400 LOC) + native RFC 9562 UUID v4/v7 over `rustbox-sys::getrandom` | **C** | `ibig 0.3.6` (`su=12`), `crypto-bigint 0.7.12` (`cmov`, `num_traits`, `su=14`), `num-bigint-dig 0.9.1` (4 unsafe deps), `bnum 0.14.4` (`su=50`), and `uuid 1.29.3` (`su=23`) all failed `-F unsafe_code`. |

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Help and GNU roff | Compare `roff` for generating manual pages and mandoc for rendering man/mdoc input. A pager, searchable name index, Texinfo reader and full groff toolchain serve different consumers. | [roff 1.1.1](https://docs.rs/crate/roff/1.1.1) · [mandoc](https://mandoc.bsd.lv/) |
| Fonts | Compare `ttf-parser` and `read-fonts` for OpenType metadata. The two tested floating-point configurations failed the transitive lint. Discovery, fallback and fontconfig matching also need a policy engine. | [ttf-parser 0.25.1](https://docs.rs/crate/ttf-parser/0.25.1) · [read-fonts 0.47.0](https://docs.rs/crate/read-fonts/0.47.0) · [fontdb 0.24.0](https://docs.rs/crate/fontdb/0.24.0) |
| Keyboard | Evaluate `x11rb-protocol` with `xkb` for X11 requests/events. Compare `kbvm` for keymap interpretation and `psf2` for console fonts. Linux console ioctls remain separate. | [x11rb-protocol 0.14.0](https://docs.rs/crate/x11rb-protocol/0.14.0) · [kbvm 0.2.0](https://docs.rs/crate/kbvm/0.2.0) · [psf2 0.4.0](https://docs.rs/crate/psf2/0.4.0) |
| Clipboard | Evaluate X11 selection messages in the X11 protocol engine. Compare `wl-clipboard-rs` for Wayland ownership, MIME negotiation and transfers. Test ownership after the initiating command exits. | [x11rb-protocol 0.14.0](https://docs.rs/crate/x11rb-protocol/0.14.0) · [wl-clipboard-rs 0.9.5](https://docs.rs/crate/wl-clipboard-rs/0.9.5) |
| Audio | Evaluate `midi-types` for MIDI messages. Compare ALSA and PipeWire crates for device and session behavior. MIDI message types do not supply playback, capture, mixing or a session daemon. | [midi-types 0.2.1](https://docs.rs/crate/midi-types/0.2.1) · [alsa 0.12.2](https://docs.rs/crate/alsa/0.12.2) · [pipewire 0.10.1](https://docs.rs/crate/pipewire/0.10.1) |
| Graphics and gaming | Evaluate Vulkan/GL capability tools at the driver boundary. `ash` is a Vulkan binding and a reference for capability enumeration. Runtime driver integration requires a separate footprint and platform decision. | [ash 0.38.0+1.3.281](https://docs.rs/crate/ash/0.38.0+1.3.281) · [Vulkan tools](https://github.com/KhronosGroup/Vulkan-Tools) |
| Printing | Compare the `ipp` crate for IPP messages and CUPS for queue semantics. Distinguish job submission, printer discovery and legacy LPD. | [ipp 8.0.0](https://docs.rs/crate/ipp/8.0.0) · [OpenPrinting CUPS](https://github.com/OpenPrinting/cups) |
| Security | Compare `caps` for capability sets and `netlink-packet-audit` for Linux audit messages. Audit, AppArmor and file integrity are separate. Reuse zpk-rs for package integrity. | [caps 0.5.6](https://docs.rs/crate/caps/0.5.6) · [netlink-packet-audit 0.7.1](https://docs.rs/crate/netlink-packet-audit/0.7.1) |
| Miscellaneous and fun | Compare uutils for `yes`, `seq`, `expr` and `factor`. Reuse terminal/text output for optional display utilities when requested. Media transcoding is a separate codec workload. No priority engine for the entertainment collection. | [uutils coreutils](https://uutils.org/coreutils/) · [symphonia-core 0.6.1](https://docs.rs/crate/symphonia-core/0.6.1) |

### 12. Owned Elsewhere & Consumer-Gated Inventories

- **Owned by `rust-init`:** `init`, `telinit`, `runlevel`, `poweroff`, `reboot`, `shutdown`, `halt`, `service`, PID 1 supervision, service logging.
- **Owned by `zpk-rs`:** All package management and package integrity operations.
- **External shell:** Bash provides Bash syntax and builtins. Measure any required `sh` or `zsh` compatibility separately.
- **Consumer-gated inventories:** `Deprecated` (except thin aliases), `Obsolete`, `Pentesting` (except diagnostic `nc`), `GRUB CLI` preboot commands, and `Fun`.

| Comparison case | Behavior to examine | Crates and references |
| --- | --- | --- |
| Init and package operations | Existing providers. rust-init owns PID 1, service events and shutdown. zpk-rs owns packages and package integrity. | [Rootfs ownership](../GOAL.md) |
| Shell scripting and scripting keywords | Existing provider. Bash owns syntax, variables, traps, jobs and builtins. Standalone `test`, `true`, `false` and `sleep` can use shared applet logic where an executable is required. | [Bash builtins](https://www.gnu.org/software/bash/manual/html_node/Shell-Builtin-Commands.html) · [uutils](https://uutils.org/coreutils/) |
| Deprecated, iptables and obsolete | Record compatibility names and identify a real consumer for each trial. Compare the existing IP/netlink, netfilter, text or init provider where its semantics match. Legacy iptables and nftables have differing backend behavior. | [netlink-packet-netfilter 0.4.0](https://docs.rs/crate/netlink-packet-netfilter/0.4.0) · [Netfilter](https://www.netfilter.org/) |
| Pentesting and named subfamilies | The cowpatty, nmap, hydra, aircrack-ng, Metasploit and John inventories are recorded for scope tracking. Ordinary socket diagnostics and defensive audit/reporting are covered by networking and security. No build-chain dependency was identified. | [Kernel build requirements](https://docs.kernel.org/6.12/process/changes.html) |

## Original survey failure and license counts

These are the original survey classifications for the tested releases and features. A changed configuration can be retested and recorded as a separate observation.

| Failure Mode | Probes | Notable Examples & Root Cause |
| --- | --- | --- |
| **Failed `#![no_std]` (`std` / `panic_impl` conflict or broken `no_std`)** | 34 | `imara-diff`, `roff`, `apparmor-policy`, `quick-xml`, `mail-parser`, `syslog_loose`, `usb-ids`, `lzma-rs`, `bzip2-rs`, `sevenz-rust2`, `cab`, `unrar-rs`, `pure-magic`, `ico`, `luks-core`, `kbvm`, `qcow2-rs`, `pgp`, `chksum-*`, `deflate`, `fdeflate`, `fatfs` (defunct `core_io`), `crc32-v2` (defines `#[global_allocator]` in lib!), `lz4_flex/frame` (`std::io`) |
| **Failed Transitive `unsafe` (crate compiled `no_std`, dep failed `-F unsafe_code`)** | 50 | Tested RustCrypto configurations (`hybrid_array`, `cmov`, `zeroize`, `const_oid`, `flagset`, `base64ct`, `libc`), `jaq-*` (`dyn_clone`, `once_cell`, `typed_arena`, `hashbrown`, `regex_automata`), `ratatui` (6 deps), `read-fonts` (`bytemuck`, `libm`, `once_cell`, `smallvec`), `hickory-proto` (11 deps), `embedded-tls` (8 deps), `trouble-host` (13 deps), `smoltcp` (`byteorder`, `stable_deref_trait`), `gpt_disk_io` (`bytemuck`, `ucs2`), `diffy` (`foldhash`), `ext4plus` (`pin_project_lite`), `pbz2-core` (`bytemuck`), `roxmltree` (`memchr`) |
| **Failed Self `unsafe` (crate itself compiled `unsafe` under `-F unsafe_code`)** | 15 | `data-encoding`(6), `base64ct`(4), `der`(4), `anstyle`(1), `psf2`(2), `hmac-sha256`(1), `hmac-sha512`(1), `sha1_smol`(2), `tiny-keccak`(3), `ibig`(12), `midly`(14), `uuid`(23), `ruzstd`(39), `bnum`(50), `tpm2-protocol`(77) |
| **Metadata / Feature Conflict or Not Found** | 5 | `pbz2_core` (renamed to hyphenated `pbz2-core`), `md-5/force-soft` & `ruzstd/alloc` & `embedded-fatfs/alloc` (non-existent feature names), `hmac-sha1-no-std` (not on crates.io) |
| **Passing configurations flagged by the original license preference (A2)** | 4 | `rs_md5`, `rs_sha1`, `rs_sha256`, `rs_sha512` (passed strict A1, but `GPL-2.0-only` when MIT/Apache-2.0 `md5` + `sha2-const` pass strict A1) |

### AWK frontend trial and indexed search

Rustbox adopted the lexer, AST, and recursive-descent parser from MIT-licensed `awk 0.1.2` (crate SHA-256 `41e3d09b1fe9de9656651da5b1e2b7a1e631a82ec3f520cd4b387fc995c39ce5`). The dependency-free `no_std` syntax library forbids unsafe code. The initial import parsed two of six Linux 6.12 programs. The revised parser reads functions and rules in one pass, handles slashes inside bracket expressions, preserves multiline statement bodies and argument lists, and bounds native stack and expression-tree growth. All six programs parse on x86_64 and AArch64 Linux. Run `LINUX_SOURCE=/path/to/linux-6.12 cargo test -p rustbox-awk-syntax -- --include-ignored`. [Rust tests](../engines/awk/tests/syntax.rs) · [Upstream source](https://docs.rs/crate/awk/0.1.2/source/src/)

A host experiment paired this frontend with the upstream interpreter. GNU awk agreed byte for byte on the arm64 capability and system-register headers (6,063 and 434,001 bytes), the x86 instruction table (87,121 bytes), and the kernel reformatter on a disassembly of the test container’s `/bin/true` (159,551 bytes). The remaining two scripts reproduced GNU awk’s ranges and verification report on a one-module linker-map fixture. The parser tests also passed host AddressSanitizer. Valgrind on x86_64 with glibc reported zero errors. On the static musl test binary, Valgrind reported uninitialized-value branches in the allocator, so the musl Memcheck result is open. The interpreter was used only for comparison and still has the independently observed leftmost-longest matching discrepancy. The host experiment predates the standalone Rustbox implementation described below.

`fast-grep 0.5.0` remains an option for indexed repository search. Its postings and memory-mapped index serve repeated queries. The grep build profile reads records from pipes and named operands. `awkrs 0.5.11` remains a GNU awk comparison candidate. Its default dependency graph includes Cranelift and GMP/MPFR. [fast-grep source](https://docs.rs/crate/fast-grep/0.5.0/source/) · [awkrs compatibility](https://github.com/MenkeTechnologies/awkrs/blob/main/docs/COMPATIBILITY.md)


### Standalone AWK for Kbuild

The `awk` executable uses the MIT-licensed `awk 0.1.2` parser, scalar, evaluation and formatting algorithms with the Rustbox C-locale ERE engine and confined Linux streams. Both applet and parser forbid unsafe code and use `core` and `alloc`. The runtime processes records incrementally. It reads named programs and operands, writes to stdout or stderr, and can resolve script-computed regular-file inputs beneath an explicit `--build-root DIR`. The process has no shell or filesystem-output capability. [AWK applet](../applets/awk/src/lib.rs) · [Linux streams](../crates/rustbox-sys/src/stream.rs)

The interpreter supports single-byte record separators, associative arrays, user functions, numeric and formatted output, pattern ranges, ERE matching and substitution. The standalone executable matched GNU awk on all six Linux 6.12 scripts on both architectures, including the two linker-map scripts on a one-module fixture. General GNU awk compatibility remains open, including paragraph and regex record separators, non-C locales, fractional exponentiation and several GNU builtins. Shell pipelines, `system()` and script-selected output files are outside the approved interface. [Qualification results](../GOAL.md#standalone-awk-qualification) · [Executable tests](../tests/awk.rs) · [Kernel build driver](../tests/kernel-awk.rs)
