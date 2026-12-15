# Rustbox code and size review

## Source evidence

The review at `b0c81f79` covers all 507 tracked Rust files under applets,
crates, engines and platform. The [source join](../tests/release-mir/README.md#linking-source-lines)
combines line roles, diagnostic line tables and the latest per-body checks.
All 14,312 MIR bodies on each target matched their annotated counterparts.

| Evidence on either Linux target | Rust lines |
|---|---:|
| Both a local operation start and a diagnostic location | 64,045 |
| Local operation start only | 44,039 |
| Diagnostic location only | 5,960 |
| Neither | 103,956 |
| Total | 218,000 |

An operation can span several lines. Many declarations, literal tables and
macro inputs have no direct location. Of the 103,956 lines with neither
signal, 58,751 fall within function or method syntax, 11,310 carry test
roles, 13,116 are blank or comment lines, and 20,779 have other roles.
These categories cannot establish the necessity of an individual line.
A total of 1,622 lines have starts from both checked and unchecked bodies.

Of 6,578 function and method ranges, 266 contain only checked return-place
locations, 5,439 only unchecked locations, and 870 a mixture. These
counts include nested bodies and exclude trait signatures without bodies.
Three ranges have no target return-place location. Each has a separate
build role.

| Range | Reason to retain |
|---|---|
| [Generator build script](../crates/rustbox-multicall-abi/build.rs#L1) | Runs on the host. Both Cargo output files contain its final `-lc` link directive. |
| [ELF source](elf/src/parse.rs#L29) | Implements the standard error chain when the local ELF library is built with its declared std feature. The installed build selects the core implementation. |
| [ELF conversion](elf/src/parse.rs#L160) | Converts an I/O error into the corresponding parse error for that same optional library configuration. |

### Decisions from the line review

* In [compcol](compcol/UPSTREAM.md) and [zrip-encode](zrip-encode/UPSTREAM.md)
  the local manifests could never enable several inherited feature branches.
  Removing these branches, redundant conditional attributes and an unused
  private option reduced the four trees by 209 Rust lines, from 218,209 to
  218,000. The private field removal changes derived Debug text for the
  encoder options. The 54 installed binaries and command mappings stayed
  identical. The local manifests now reject undeclared feature names.
  Host runs passed 77 compcol tests, both opt-in probes and 26 encoder tests.
  Both Linux guests passed gzip, bzip2, xz, LZ4 and Zstandard round trips.
* In the [byte scanner](sedes/src/bytes.rs), lines 3–16 produce replicated
  input bytes and one bit per equal byte. Lines 18–43 count the bits or
  select the first or last lane. Lines 45–144 maintain the traversal index
  and handle incomplete words without reading outside the slice. The
  checked arithmetic and scan model cover those decisions. Lines 146–250
  choose a critical split and skip impossible substring positions. Those
  two routines still require an independent refinement. Lines 252–298
  check neighboring bytes, boundaries and periodic patterns.
* In [ACL handling](primitive-core/src/acl_xattr.rs), lines 14–42 keep the
  on-disk tag and ID distinct from the low three permission bits.
  Intersection constrains effective access and union builds the aggregate
  mask. A packed-word round trip does not establish the validity of the
  surrounding record stream or the correctness of applying an ACL.

## Locate after R4

Compared with `5b21e861`. [Locate](../applets/primitives/ports/locate.rs)
checks a literal prefix before asking [sedes](sedes/src/bytes.rs) for a
substring. It reads the option flags once, borrows unmodified patterns and
reuses one buffer for case folding across records. Regular expressions
already handle case through the compiled matcher. They receive original
bytes without an extra lowercase copy. The pager is unchanged.

The installed primitives executable shrank by 144 bytes on ARM64 and
128 bytes on x86_64 in both profiles. All other installed executable
hashes and link mappings matched. The full build emits two fewer closures
per target. The functional proof count stays at 4,676 per target.

| Query | ARM64 before → after (ms) | x86_64 before → after (ms) |
| --- | ---: | ---: |
| Immediate /usr/ prefix | 210 → 150 | 220 → 180 |
| .so.6 suffix | 340 → 240 | 350 → 280 |
| Missing unknown | 300 → 230 | 330 → 240 |
| Case-insensitive LIBRARY | 490 → 280 | 500 → 340 |
| Repetitive, missing | 930 → 30 | 1,460 → 30 |

Each row uses `locate -c` in diskless Linux QEMU guests with both revisions
in one guest per architecture. The first four scan 200,000 LOCATE02 names
of the form `/usr/lib/library%06d.so.6` starting at zero. The last scans
15,000 names comprising `/usr/`, 512 copies of a, a dash and six digits,
looking for 30 copies of a followed by b. One warmup per binary precedes
five alternating paired samples. Every run checks status and count.
Medians use guest uptime with 10 ms resolution. These measurements combine
the changes above. Native Linux speed and peak memory remain unmeasured.

Both guests passed [11 fixed cases](../tests/locate-search.sh) and 40
independent comparisons on 1,003 paths including high bytes, long runs
and a 4,095-byte path. The host also compared 200,000 generated byte
pairs with a window scan. The tests cover selected cases. The complete
substring algorithm and record loop still need functional proofs.

## R4 qualification

Compared `62cba4a4` with `d09e878d`. Full retains 309 names with identical
command-to-executable mappings on both targets. Compact retains 308 names. Each installed
ELF counts once.

| Linux musl | R3 bytes | R4 bytes | Saved |
|---|---:|---:|---:|
| ARM64 full | 5,727,216 | 5,527,464 | 199,752 (3.49%) |
| x86_64 full | 6,731,448 | 6,508,624 | 222,824 (3.31%) |
| ARM64 compact | 5,231,072 | 5,057,520 | 173,552 (3.32%) |
| x86_64 compact | 6,207,008 | 6,011,488 | 195,520 (3.15%) |

The largest savings came from rustbox-primitives and awk. Three binaries
grew. In ARM64 and x86_64 order, pkgconf added 9,176 and 12,128 bytes, bc
added 4,912 and 8,200, and rust-init added 2,144 and 1,712. The four Rust
source trees total 218,207 lines, down 64. These measurements establish
size changes only. Native throughput and peak memory remain unmeasured.

* Frozen strict builds matched all 54 installed binaries to their proof
  builds. [Release MIR](../GOAL.md#release-mir-and-proof-coverage) checked
  4,211 of 14,314 bodies per target. Lean rejected 15 altered decisions
  on each. The final commit added three bodies outside the checker.
* Both QEMU guests passed 188 tests each, the PID 1 file options probe,
  five codec round trips and smoke checks for cp, install, awk, jq and ZIP.
  Both matched GNU bc 1.07.1 for a 4,097-term sum, precedence, short
  circuiting and nine Linux 6.12 time constant headers. The x86_64
  [calculator suite](../tests/bc.rs) also passed 512 arithmetic cases
  and 200,000 conversions in a C header consumer under UBSan.
* Host checks passed for ELF (100), compcol (78 including SA-IS) and zrip
  (108). The decoder comparison matched 2,621,440 x86 and 4,194,304 ARM64
  observations. Linux x86_64 passed 184 archive checks including 2,343 GMP
  members, 29 external decodes, ZIP, 108 jq comparisons, 87 repair checks,
  generator compatibility and runtime, file effects, private partition
  images, pager sessions and loopback HTTP and HTTPS tests.

### R4 compatibility limits

The x86_64 R3 rebuild matched all 14 archived executable hashes. With R3
as the reference, R4 matched 35 AWK cases and 270 Coreutils comparisons.
The terminal run supplied a live pseudoterminal to util-linux script so
early EOF could not inject an extra Ctrl-D into raw mode.

Two GNU comparisons remain open on both revisions. GNU awk 5.4.0 differed
on the second substitution with an unmatched optional capture in
[gensub](../tests/awk.rs). In the Docker pseudoterminal, GNU Coreutils
9.12 reported `bf` for the control field of `stty -g` and both Rustbox
revisions reported `f00bf`. Neither GNU suite counts as passing here.
Full boot, toolchain rebuilds and whole-program refinement remain open.

## R3 qualification

Compared `073cd054` with the repaired `zero-fat-r3` code at `9d336e06`.
The installed name and alias maps match on both targets. Full retains 309
names and 14 executables. Compact omits objdump. Sizes count each ELF once.

| Linux musl | Before | After | Saved |
|---|---:|---:|---:|
| ARM64 full | 6,570,088 | 5,727,216 | 842,872 (12.83%) |
| x86_64 full | 7,777,400 | 6,731,448 | 1,045,952 (13.45%) |
| ARM64 compact | 6,004,336 | 5,231,072 | 773,264 (12.88%) |
| x86_64 compact | 7,179,696 | 6,207,008 | 972,688 (13.55%) |

The largest full-profile reductions were jq on ARM64 and rustbox-archive on
x86_64. The sole increase was 56 bytes in x86_64 flex. The prior locate and
pager experiment remains unapplied. The new local SNTP implementation no
longer depends on cfg-if. The [catalog](CATALOG.md) identifies other local
replacements. These transfers of maintenance responsibility need continued
comparison with upstream implementations.

The inventory covers 5,217 tracked files and 1,594,963 text lines. The four
Rust source trees fell from 442,221 to 218,271 lines, including tests and
comments. The Linux ABI trim accounts for 132,141 of the removed lines.
501 of 508 Rust files appear in release inputs, with rows in 464. Diagnostic
builds attribute 69,726 distinct lines. The remaining 148,545 require
classification before any deletion. The branch removed test modules along
with production code. Reinstated checks exercise the retained interfaces,
including service slots, the typed grammar and bounded sequence output.

* Frozen strict full and compact builds matched all 54 installed executables.
  [Release MIR](../GOAL.md#release-mir-and-proof-coverage) checked 4,175 of
  14,115 full bodies per target. Lean rejected 15 altered decisions per target.
  Both disposable Linux guests passed the init file options probe.
* Each QEMU guest passed 177 unit and integration tests including 63 init
  tests. Each ran five codec round trips and cp, install, jq, awk and ZIP checks.
  The host passed 100 ELF, 75 compcol including the separate SA-IS probe,
  and 107 zrip checks. [Decoder comparison](../tests/compact-decoders.sh)
  matched 2,621,440 x86 and 4,194,304 ARM64 observations.
* The bzip2 inverse now walks stable occurrence ranks forward. An independent
  stable sort checks arbitrary columns, including multiple cycles. XZ and
  Zstandard allocation checks rely on restored test-only counters.
* x86_64 Linux passed 184 archive checks including 2,343 GMP members, 29
  external decodes, ZIP, 108 jq comparisons, 87 repair checks, file effects,
  pager sessions, partition comparisons on private images and loopback HTTP
  and HTTPS fetches. A host calendar comparison checked 650 next-wakeup
  values including the skipped leap year in 2100.
* These results leave full CLI parity, the complete boot and toolchain matrix,
  native speed, peak memory, independent review of new cryptographic code
  and whole-program refinement open. Tests for removed upstream APIs are
  outside the current suite.

## Original research baseline

Snapshot `e56c30ca`, Rust 1.99.0, Linux musl, full release, 309 names under
`/usr/bin` including dispatchers and aliases. The counts exclude external
providers and optional overlays. No production change was applied in this review.

## What earns a place

For each proposed change, identify its caller, observable behavior, failure
behavior and the smallest test that would fail without it. For a helper shared
by applets, include a caller from each affected executable. For an import, record
the upstream version, features, local differences and what makes the existing
engine insufficient. Measure the whole installed tree once per ELF. Measure
startup, steady-state time and peak memory separately on both architectures.

Keep boundary checks, cleanup, byte preservation, proofs, tests, attribution
and invariants even when they have no instruction address. Assess a redundant
branch by removing it in isolation and repeating the relevant checks. Where
evidence is missing, record the unanswered question. A compiler line table
alone cannot establish that a line is necessary, reached, safe or correct.

## Scope of the evidence

The inventory accounts for 5,791 tracked Git objects, including 5,778 text
files and 13 binary files. All 1,821,147 text lines have contiguous inclusive
ranges. The archived `backup/` tree accounts for 1,323,895 of them. It has no
release dependency entries. Tests and proofs have separate roles. Three
tracked Finder metadata files have no identified build purpose.

| Rust sources | Files | Release inputs on either target | Files with diagnostic rows | Lines | Distinct lines with rows |
|---|---:|---:|---:|---:|---:|
| applets | 210 | 210 | 210 | 100,741 | 37,066 |
| crates | 65 | 63 | 52 | 15,534 | 6,028 |
| engines | 335 | 324 | 276 | 192,134 | 32,451 |
| platform | 445 | 54 | 4 | 133,812 | 32 |
| Total | 1,055 | 651 | 542 | 442,221 | 75,577 |

The two diagnostic builds attribute 70,610 lines on ARM64 and 73,894 on
x86_64, with 68,927 in common. The remaining **366,644** lines in those four
trees have no attribution. They include declarations, macros, data, comments,
tests, inactive features and optimized code. In particular, 109 Rust files
appear in release dependency files with no attributed line. Examples include
ELF ABI constants, generated decoder tables and the `cfg-if` macro. Diagnostic
`.text` matched the stripped builds byte for byte in only 2 of 28 comparisons.
Use these rows to locate candidates, then measure the stripped releases.

Of the 404 Rust files outside both release input sets, 391 belong to the
platform tree, eight are tests or examples and five are optional upstream
adapters. Those five are [Chrono and Jiff](croner/src/time/mod.rs) and
[SNTP utilities](sntpc/src/lib.rs) including Unix and Windows backends.
They account for 326 lines. Omitting those sources alone saves zero installed
bytes. Retain them with their upstream sources unless maintenance cost
justifies a documented trimmed import.

## Where to spend review time

Full installations occupy 6,570,088 and 7,777,400 bytes. Compact omits
`objdump` and occupies 6,004,336 and 7,179,696 bytes respectively.
The largest named ARM64 text symbol in each link map is a review starting
point. Inlining can include many callees. Symbol size says nothing about CPU
time. The last column lists experiments or preservation requirements.

| ELF | Names | ARM64 bytes | x86_64 bytes | ARM64 symbol (bytes) | Review and acceptance workload |
|---|---:|---:|---:|---|---|
| rustbox-primitives | 231 | 2,183,448 | 2,714,368 | env (72,468) | Inspect inlined dispatch first. Compare startup of true, env and find. For ps, compare linear membership with sorted selectors at 1, 8 and 1,024 PIDs. Keep output order. |
| rustbox-archive | 34 | 800,360 | 968,520 | zrip decode_sequences_dispatch_room (20,188) | Keep compcol, zrip, ferrotape, rawzip and byte-path cpio. Compare decoder buffers on small members and large mixed streams. Check links, checksums, segment boundaries and peak memory. |
| rust-init | 8 | 592,336 | 699,648 | run_init (42,788) | Measure idle wakeups and service restart latency before changing timers. Exercise simultaneous child exits, readiness changes and scheduled jobs. |
| objdump | 1 | 565,752 | 597,688 | fARM64 decode_into (44,588) | Keep optional. Compare generated table layout against both instruction corpora and invalid encodings. Preserve cross-disassembly. |
| jq | 1 | 415,328 | 485,640 | run (14,508) | Keep jaq-core and hifijson. Measure parsing and evaluation separately on wide integers, escapes, streams and deeply nested values. |
| awk | 2 | 405,976 | 479,488 | call_inner (15,532) | Profile argument copies on repeated calls. Check arrays by reference, recursion, byte locale and field rebuilding. |
| sed | 10 | 331,944 | 387,848 | main closure (23,552) | Reuse sedes and diffy. Compare literal filtering on sparse and dense matches. Check captures, zero-length matches, patch output and errors. |
| rustbox-elf | 10 | 293,024 | 344,704 | dispatch (22,900) | Share ELF and gimli readers. Compare section-only access with decompression on demand using stripped and compressed DWARF inputs. |
| m4 | 1 | 281,264 | 324,360 | parse_branches (12,672) | Measure repeated expression compilation in regexp and patsubst. Bound any cache. Replay Autoconf, GMP, quoting and capture tests. |
| pkgconf | 2 | 163,984 | 190,168 | query (12,244) | Measure dependency clones in public and private visits using the existing cache and budget tests. Preserve flag order and cycle handling. |
| bison | 1 | 145,936 | 162,912 | emit (18,360) | Measure generated output separately from lilytub-lalr construction. Compare emitted bytes and run the generated Kconfig parser. |
| rustbox-accounts | 5 | 143,248 | 148,696 | dispatch (17,268) | Keep a separate executable. Compare shared account parsing only. Preserve failure behavior and file ownership checks. |
| bc | 2 | 128,448 | 141,504 | restrict (8,028) | Keep platform policy intact. Measure existing limb algorithms near multiplication thresholds, plus decimal scale, signs and dc stack behavior. |
| flex | 1 | 119,040 | 131,856 | run (13,480) | Reuse sedes scanner construction. Compare generated table size and token streams, including longest match and rule priority. |

Five engine directories have diagnostic rows in multiple executables.
`primitive-core` reaches seven, `sedes` five, `elf` four, and `compcol` and
`init` three each. Shared source can still cost machine code in multiple
ELFs. Count actual bytes before combining any groups. The existing
[catalog probes](catalog-probes.tsv) report 28 strict passes in 132 rows.
The separate [crate screen](crate-screen.tsv) reports 36 two-target passes
in 57 rows. These earlier screens overlap and do not establish workload parity.

## Measured experiments

* **Skip the extra linker flag.** Following the [Safe ICF research](https://research.google/pubs/safe-icf-pointer-safe-and-unwinding-aware-identical-code-folding-in-gold/),
  relinking the same objects with LLD `--icf=safe` produced 28 byte-identical
  executables. Keep the current size profile. [Cargo profiles](https://doc.rust-lang.org/cargo/reference/profiles.html)
  describe the tradeoffs. Reserve [PGO](https://doc.rust-lang.org/rustc/profile-guided-optimization.html)
  for representative training and independent holdout workloads.
* **Hold the blanket search change.** Replacing literal window scans in
  [locate](../applets/primitives/ports/locate.rs) and the [pager](../applets/primitives/src/pager.rs)
  with [the existing byte search](sedes/src/bytes.rs) saved 256 and 288 bytes.
  It includes short cases and [Crochemore and Perrin's Two-Way algorithm](https://igm.univ-mlv.fr/~mac/Articles-PDF/CP-1991-jacm.pdf).
  The standalone macOS ARM64 comparison agreed on 50,000 generated byte pairs.
  The two implementations passed eight Linux locate output/status cases on
  each architecture. Each passed six redirected comparisons and 12 terminal
  sessions on x86_64. ARM64 QEMU checked redirected less and more only.

Median elapsed milliseconds for one x86_64 Docker `locate -c` process scanning
40,000 generated LOCATE02 records, nine alternating samples after warmup.
Each run checked count and status. The host was Apple Silicon. Treat these as
comparative guest measurements. Native Linux timings and peak memory are open.

| Query | Existing | Shared search |
|---|---:|---:|
| Immediate /usr/ prefix | 170.01 | 202.52 |
| .so.6 suffix | 233.81 | 233.85 |
| Absent literal on short paths | 203.98 | 204.48 |
| Absent repetitive pattern on long paths | 2,972.83 | 1,330.85 |

The [follow-up](#locate-after-r4) tested buffer reuse and skipping the
extra fold for regex queries alongside an immediate prefix check.
The [Rust Performance Book](https://nnethercote.github.io/perf-book/heap-allocations.html)
explains buffer reuse. Compare with [memchr](https://github.com/BurntSushi/memchr)
as an external benchmark under the existing dependency policy.

**One fewer dependency, mixed size result.** The only consumer of `cfg-if`
is `sntpc`. A scratch build replaced its three invocations with
[`core::cfg_select!`](https://doc.rust-lang.org/core/macro.cfg_select.html)
and explicit empty fallback arms. This removed one local package and both
strict full builds passed. Against a control rebuilt in the same directory,
the full installation grew by 16 bytes on ARM64 and shrank by 16 on x86_64.
`rustbox-primitives` retained its size on both. There was no runtime parity
test of this variant. Prefer the upstream source until the next import review.

## Research applied to the remaining decisions

* [Gallant on regex internals](https://burntsushi.net/regex-internals/) and
  [Cox on regex virtual machines](https://swtch.com/~rsc/regexp/regexp2.html)
  motivate comparing literal prefilters with direct execution. Preserve GNU
  matching semantics. [Myers on edit distance](https://par.cse.nsysu.edu.tw/resource/lab_relative/Myer86.pdf)
  motivates testing both small edits and unrelated files before changing diffy.
* [Langdale and Lemire on JSON](https://arxiv.org/abs/1902.08318) separate
  structural scanning from parsing. Profile both phases before replacing jq's
  parser. A faster scanner cannot fix expensive filter evaluation.
* [DeRemer and Pennello on LALR lookaheads](https://3e8.org/pub/scheme/doc/parsing/Efficient%20Computation%20of%20LALR%281%29%20Look-Ahead%20Sets.pdf)
  provide a reference for parser construction. Check the emitter separately.
  Compare [Rust slice operations](https://doc.rust-lang.org/stable/core/primitive.slice.html)
  before adding a selector index. Use [GMP's multiplication analysis](https://gmplib.org/manual/Multiplication-Algorithms.html)
  to design limb-size sweeps for the existing [arithmetic](primitive-core/src/factor.rs).
* Use the [Zstandard specification](https://www.rfc-editor.org/rfc/rfc8878.html)
  and [LZ4 block format](https://github.com/lz4/lz4/blob/dev/doc/lz4_Block_format.md)
  for codec boundaries. [MaskRay on compressed debug sections](https://maskray.me/blog/compressed-debug-sections)
  explains why section-specific access matters for ELF tools. Check event-loop
  changes against [epoll semantics](https://www.man7.org/linux/man-pages/man7/epoll.7.html).

## Reproducing the inventory

Run from a clean source checkout with the pinned toolchain, both musl targets,
the normal project linker environment and LLVM 23 `llvm-dwarfdump` on PATH.
Use a new directory. The script reads tracked blobs from HEAD and requires
installed binaries to match the measured builds. Do not mix revisions.

```sh
out=$(mktemp -d)
export RUSTC_WRAPPER="$PWD/tests/archive-codecs/strict.py"
for a in aarch64 x86_64
do
    t="$a-unknown-linux-musl"
    make release TARGET="$t" TARGET_DIR="$out/build" &&
    make install TARGET="$t" TARGET_DIR="$out/build" DESTDIR="$out/$a/full" &&
    CARGO_PROFILE_RELEASE_DEBUG=line-tables-only CARGO_PROFILE_RELEASE_STRIP=none \
        make release TARGET="$t" TARGET_DIR="$out/lines" || exit 1
done
python3 tests/line-inventory.py "$out/build" "$out/lines" "$out" "$out/report"
```

`commands.csv` associates installed names with owners. `files.csv` records
path-based roles, Cargo dependency files and attribution counts. Join it to
`lines.csv.gz` by path. The inclusive ranges list diagnostic owners separately
on each target. Blank owners indicate missing evidence. Roles are a triage
aid. For example, a release dependency may be listed for every binary in a
package while only one binary uses its code. Use [the MIR checks](../tests/release-mir/README.md)
for the distinct question of implementation refinement.
