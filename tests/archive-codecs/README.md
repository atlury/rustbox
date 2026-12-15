# Archive and compression

## Combined executable

Build the full or compact profile from [GOAL.md](../../GOAL.md) for each Linux target. Use clean staging directories.

Cargo builds one `rustbox-archive` target. Both profiles install `rustbox-compress` and all 18 archive and compression command names as direct relative links to that file. The installed driver checks the link targets and invokes both families through both dispatcher names. The [module and initramfs checks](../module-tools/README.md) cover nine additional commands in this executable.

| Stripped executable | ARM64 bytes | x86_64 bytes |
| --- | ---: | ---: |
| Full combined | 618,600 | 718,760 |
| Compact combined | 618,600 | 718,760 |
| Historical full pair | 1,484,320 | 1,740,768 |
| Original combined build | 936,088 | 1,108,544 |

Zrip adds trained and raw dictionary support. The original comparison below used isolated probes. See the local source records for [compcol](../../engines/compcol/UPSTREAM.md), [zrip-core](../../engines/zrip-core/UPSTREAM.md), [zrip-encode](../../engines/zrip-encode/UPSTREAM.md) and [zrip-decode](../../engines/zrip-decode/UPSTREAM.md). Each vendor manifest selects only the modules in the offline build.

The [installed driver](installed.py) needs the fixtures from `writers.py` and `check.py prepare` below and the GMP release tarball. On the reference host run `python3 tests/archive-codecs/features.py prepare "$FIXTURES"` once. Copy that same directory to every Linux run. Use a separate output directory per installation. The tested processes see only the staged bin directory in PATH. GNU tar and optional GNU cpio run separately.

```sh
python3 tests/archive-codecs/installed.py "$BIN" "$FIXTURES" "$OUT"
```

On the reference host pass the resulting output directories to the checks below. Both verify commands accept additional directories for more profiles.

```sh
python3 tests/archive-codecs/installed.py verify "$OUT_ARM" "$OUT_X86"
python3 tests/archive-codecs/features.py verify "$FIXTURES" "$OUT_ARM" "$OUT_X86"
lean +leanprover/lean4:v4.36.0 --run proofs/Archive.lean "$OUT_ARM/records" "$OUT_X86/records"
python3 tests/archive-codecs/refine.py
(cd proofs && java -cp "$TLA_JAR" tlc2.TLC ArchivePublish)
(cd proofs && java -cp "$TLA_JAR" tlc2.TLC ArchiveWorkers)
```

Both full and compact installations passed 206 command checks each on ARM64 and x86_64 in Linux 6.12.121 guests with Landlock and GNU cpio available. The [archive qualification](../qualification/README.md) includes named-output preservation at item limits and display ratio boundaries. Checks cover legacy LZ4 across 8 MiB, concatenation, truncated input, prior-output preservation, directory suffixes, selection, links, non-UTF-8 names and extraction of GMP 6.3.0. The GMP test compares all 2,343 listed names and the contents of `configure`. An earlier run across all four installations produced byte-identical samples and passed 29 independent decodes each. These include two-worker batches for all five standard formats, XZ x86 and ARM64 BCJ, trained and raw Zstandard dictionaries, and enabled and disabled Zstandard checksums at levels 3 and 19.

The [installed tests](installed.py) also check the 2 MiB stdout buffer with
concatenated gzip members. Rejection before the first flush leaves stdout
empty. After a flush, output must be a prefix of the accepted bytes and end
less than one 16 KiB read short of the limit. A single decoder read can span
members. The [callback proofs](../release-mir/README.md#streaming-callbacks-and-adapters)
use the same rule for each supplied chunk.

## Functional regressions

Run in a disposable Linux container. Use a root user with file ownership permissions to include the three ownership checks. Each command receives the staged bin directory as its entire PATH. GNU tar supplies the sparse fixture. GNU cpio, when installed, independently reads both hardlink names.

```sh
python3 tests/repair-contracts.py "$BIN" >links.trace
lean +leanprover/lean4:v4.36.0 --run proofs/ArchiveLinks.lean links.trace
```

Both profiles on both targets passed 87 invocations each. The 30 rows per trace cover every nonempty subset of four names in two successive newc archives, with opposite data placement and reused inode numbers. Python checks inode identity and absence of unselected names. It also replaces one of the names in a later segment and checks that its former alias retains the original bytes. Lean checks the observed content matrix independently. This covers the fixtures and abstract group identities. The Rust extraction loop still needs refinement.

## Proof scope

The layout driver observes the next name offset for a two-entry GNU tar or newc archive at eight payload lengths. The MIR driver uses Rust 1.99.0 release output and Lean 4.36.0. It translates the padding calculation, newc field conversion, both end markers and the compression signature decision tree. Lean checks the classifier for every 64-bit length and every possible six-byte prefix, including bounds on each probe. A negative control mutates the gzip decision in a copy of the MIR. Both targets produced a counterexample. The trusted translator recognizes a restricted set of MIR patterns. Its models assume the semantics of integer conversion, slices, and sink calls. It does not translate the full parser loops, codec internals, allocator, filesystem or pthread operations. The ordered-result lemma applies to the abstract worker model.

TLC checked 226 states for two writers using private staging files and atomic rename. An additional 53 states cover two successive two-worker batches, ordered output and failure before publication. General concurrent filesystem interference and crash recovery are outside these models.

## Instrumentation

Run `RUSTC_BOOTSTRAP=1 sh tests/archive-codecs/instrument.sh` with Rust 1.99.0, rust-src and both Linux GNU targets. Copy the target-specific directory under `target/archive-codecs/san` and the test script to a fresh Linux test tree. Run `bash tests/archive-codecs/run-instrument.sh` there. The script first links the combined CLI with GNU libc and round-trips 3 MiB through two gzip workers and the host gunzip. The engine harness compares gzip output for the same bytes read in one call and through short reads. It links against GNU libc and uses the existing Execute startup path to allow sanitizer shadow mappings. The shipped static musl commands were exercised separately.

- Both architectures passed 13 codec and 16 archive round trips in each of the checked, AddressSanitizer and MemorySanitizer modes, with overflow and Rust UB checks. The launcher retries only the exact pre-main MSan mapping error. The retry count depends on host mappings.
- x86_64 Valgrind 3.22 reported 1,347 allocations and frees, zero live bytes and zero errors. The host Apple ARM64 ASan run passed the short-buffer test. Both Linux builds passed Clippy with warnings denied for the applets and engines. The separate strict build applies `-F unsafe_code` outside the existing ABI, sys and libc crates.
- Run `bash tests/archive-codecs/consumer.sh "$BIN"` from a fresh Linux test tree containing the scripts and layout.c. GCC UBSan and gcov covered the C reader of 64 generated archives on each architecture. All 55 executable lines ran. This coverage figure applies to the C reader alone.
- On x86_64, AFL++ generated ordinary file payloads for Rustbox gzip and GNU gunzip. The latest bounded run matched 733 completed comparisons. AFL++ stalled during shutdown. The rerun used an external timeout. Counts come from completed byte comparisons.
- Ubuntu rr 5.7.0 rejected the existing performance-counter setting. Its alternate `record -n` mode reported an unknown CPU type 0x660 on this virtual x86_64 machine. No replay was obtained.

## Linux 6.12.0 kernel consumer

Append `--lz4-initramfs` to the command below for a targeted Kbuild `usr/` build with LZ4. ARM64 and x86_64 recovered the marker and produced identical `usr/initramfs_inc_data` with SHA-256 `677ea3a6e51d72a6d88c0bb0dc8b1904304c8a654ccf1f5c08cae74c18c642bc`.

Run `bash tests/archive-codecs/kernel.sh "$LINUX_SRC" "$BIN" "$EMPTY_WORK_DIR"` on each Linux architecture using the full install. Each run starts with allnoconfig, explicitly enables 64-bit mode, builds a newc archive using Rustbox cpio, enables gzip initramfs compression and builds a kernel image. Kbuild PATH is restricted to the staged commands plus Bash, sh, Make, cc, gcc, as and ld. Host libraries, absolute paths and build orchestration tools remain available. The script checks the ELF machine, image, configured compression, recovered marker and build log. The recorded kernel builds predate dispatcher consolidation. They were built without boot testing.

| Output | SHA-256 |
| --- | --- |
| ARM64 Image.gz | `bf7c1f2ae97c62e0eccdac6d4c59bf0e7e1709e25d656ff80f456e8dcf4999b0` |
| x86_64 bzImage | `8c701a9fa34509c93c3c14dd49b9e3c861d6c5d2ec2b3f96a02646dd69b1f5c6` |
| Shared initramfs_inc_data | `c6303ddf7513acfeca0524c541322512d011a60249be389d8927c8a773399e8e` |

## Upstream selection trial

These isolated probes compare candidates. They add no commands, dependencies or files to the installed rootfs. The [lockfile](Cargo.lock) pins registry releases. Rust 1.99.0 built static musl executables with defaults disabled on each upstream dependency. The driver and candidate crates use `no_std`. [The wrapper](strict.py) removes the registry lint cap and forces `-F unsafe_code` on the target graph except Rustbox's existing ABI, system and libc crates.

## Selection

Start with [KarpelesLab/compcol 0.8.3](https://github.com/KarpelesLab/compcol) using only `gzip,xz,bzip2,lz4,zstd`. Its published package identifies commit `4c6d887b1b59bfa33ed1f5c4ccddad6094cddbee`. The five formats share one [input/output loop](codec.rs). The selected crate has no normal dependencies. Keep tar header handling and extraction policy separate from the codecs.

| Stripped codec probe | AArch64 bytes | x86_64 bytes |
| --- | ---: | ---: |
| Shared five-format build | 438,552 | 487,168 |
| Shared with a 256 KiB XZ dictionary | 438,664 | 487,232 |
| Four compcol formats plus zrip 0.8.35 for Zstandard | 601,200 | 706,880 |

These sizes include the same startup and stream ABI. They exclude the separate archive fixture reader and future CLI, file replacement and extraction logic. Only the Zstandard substitution and XZ dictionary choice were measured. Other combinations may be smaller.

The archived `gzip_cmd.rs`, `xz_cmd.rs`, `zstd_cmd.rs` and `lz4_cmd.rs` total 14,443 lines, including options and tests. Adding the 1,190-line core bzip2 implementation gives 15,633. All five command paths call `read_input_or_stdin`, which returns a whole buffer. Gzip already has incremental internals. Tar and CPIO also buffer payloads. A streaming codec alone cannot change that behavior.

## Evidence and limits

- **Codec interoperability.** Each configuration passed independent compression and decompression on both targets. The driver fed reference streams through 17-byte inputs and 31-byte outputs, checked concatenated members and rejected a missing final byte. External tools recovered empty, small and 1,126,400-byte inputs. All 22 returned files, including the legacy LZ4 fixture, were byte-identical across architectures. Extra fixtures covered SHA-256 XZ and linked LZ4 frames with block checksums. The reference programs were Apple gzip, bzip2, XZ Utils, LZ4 1.11.1 and Zstandard 1.5.7.
- **Actual source archive.** XZ decoding reproduced the complete GMP 6.3.0 tar byte stream. With 17-byte reads and skips, ferrotape 0.1.1 matched GNU tar's 2,343 member names in order. GNU and PAX long names and raw ustar names also passed. Ferrotape provides ustar/PAX header encoding. Keep the archived GNU writer for long-name and link records.
- **Archived writers.** [The host test](writers.py) compiles the original record functions without changing the archive. System tar listed and read both GNU and PAX samples. System cpio listed a raw name ending in byte FF followed by an ASCII entry. The same archive yielded no entries through cpio_reader 0.1.2. A system-generated newc fixture with a single name byte changed reproduced the result on both targets. Keep byte-oriented CPIO reading and writing. Check field widths before converting sizes to 32 bits.
- **LZ4.** Use `compcol::lz4::frame` for standard files. The top-level codec has private framing. The frame decoder rejected the legacy stream used by [Linux 6.12](https://github.com/torvalds/linux/blob/v6.12/scripts/Makefile.lib#L339-L344). The fixture driver supplied the archived magic and little-endian length convention around `compcol::lz4::block`. Both directions passed for 8 MiB plus 129 bytes against the external LZ4 tool. This tests two independent blocks. The installed driver now checks the same legacy framing with `lz4 -l -c1 stdin stdout`.
- **XZ and Zstandard.** The original upstream probe emitted a single LZMA2 filter with CRC32. [Kbuild](https://github.com/torvalds/linux/blob/v6.12/scripts/Makefile.lib#L384-L430) also uses architecture filters and specific dictionary sizes. The compcol Zstandard encoder omits dictionaries and content checksums. The installed driver now includes the alloc-only zrip API. The trial used the default Zstandard levels. The kernel consumer above exercises gzip. Kernel builds with other compression configurations remain open.
- **Alternatives.** Both targets passed a fresh freestanding compiler check for miniz_oxide 0.9.1 with `with-alloc`, crc 3.4.0, lzma-rust2 0.26.0 with `encoder,lzip`, and lz4_flex 0.14.2 with `safe-encode,safe-decode,checked-decode`. Enabling XZ on lzma-rust2 failed the transitive lint in const-oid. Enabling frames on lz4_flex pulled in std and failed the lint in twox-hash. The [LZ4 block API](https://docs.rs/lz4_flex/0.14.2/lz4_flex/) requires separate framing. The [miniz_oxide](https://docs.rs/miniz_oxide/0.9.1/miniz_oxide/) alternative needs a gzip wrapper and can reuse the existing CRC engine.
- **Trial scope.** The isolated record tests never extract to the filesystem. The installed checks above exercise descriptor-relative operations and deferred symlink creation. Broader metadata, resource limits, interrupted streams and additional build consumers still need qualification.

## Memory and speed

[Measurements](results.tsv) use the first 1 MiB and 8 MiB of the GMP tar stream. All 8 MiB trials produced payload before EOF in both directions. The driver samples the child's Linux VmHWM while its input pipe is still open. Later allocations during finalization can increase peak memory. Times are single wall-clock observations including process startup and pipe I/O. The Linux environments differ, so compare profiles within a target.

The 8 MiB ARM64 XZ trial used 51,248 KiB before EOF with the default dictionary and 6,368 KiB with 256 KiB. Compressed output grew from 1,245,196 to 1,486,928 bytes. On x86_64 the corresponding memory readings were 51,236 and 6,476 KiB. For the 1 MiB sample, both XZ encoders had emitted only 24 bytes at the sample point. Buffering latency still matters for small inputs.

## Reproduce

Run from the project root with the locked dependencies cached, Rust 1.99.0, both musl targets and rust-lld. The fixture preparation needs a host with Python 3, tar, cpio and the five reference tools. Run the following once per target in a fresh working directory. Set ARCH to `aarch64` or `x86_64`. Put the GMP source archive at the path given by GMP_XZ. Its SHA-256 is `a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898`.

```sh
sh tests/archive-codecs/build.sh
trial=$PWD/tests/archive-codecs
bins=$PWD/target/archive-codecs/trial/$ARCH
work=$(mktemp -d)
cp "$bins/shared" "$bins/split" "$bins/small" "$bins/archive" "$work"
cp "$trial/check.py" "$trial/measure.py" "$work"
cp "$GMP_XZ" "$work/gmp.tar.xz"
cd "$work"
python3 "$trial/writers.py"
python3 check.py prepare
mkdir out
```

In that directory on the corresponding Linux target run `python3 check.py run` and `python3 measure.py` with GNU tar, xz and procfs available. Run `python3 check.py verify` with the resulting out directory on the reference host. The measurement driver overwrites its own scratch files in the working directory.

### Extraction permissions and repeated parent lookups

Run these commands on a case-sensitive Linux tmpfs. Pass absolute paths to the old and new tar links in separate installations. The reference is GNU tar at /usr/bin/tar. Run the Lean check on a host with Lean installed.

```sh
python3 tests/archive-codecs/parents.py "$previous" "$current"
python3 tests/archive-codecs/parent-modes.py "$current" >parent.trace
lean --run proofs/ArchiveModes.lean parent.trace
```

The first test alternates three extractions per binary, compares 2,225 entries with GNU tar and reports child CPU time. It checks data, modes and explicit timestamps. The second compares seven modes per umask, including explicit records before and after the first child. The Lean model checks that implicit permissions never grant masked bits and retain every unmasked permission. It checks explicit records take precedence in both orders. Its trace checker uses subtraction to predict the observed permissions. The model does not cover the actual Rust filesystem operations.
