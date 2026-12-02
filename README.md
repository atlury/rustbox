# Rustbox

Rustbox is a single Rust multicall binary built by mechanically normalizing,
translating, and differentially verifying canonical Linux utility sources.
It is a new project; no applet is considered complete merely because it
compiles.

The initial authoritative source releases are:

- GNU Coreutils 9.12, released September 14, 2026;
- util-linux 2.42.4, released September 21, 2026;
- GNU sed 4.10, released November 13, 2025.

Their release archives, signatures, and SHA-256 digests are pinned in
`upstream/releases.json`.  Downloaded source remains outside Git and serves as
an immutable oracle.

## Multicall interface

The final product is one `rustbox` executable.  It supports both forms:

```text
rustbox APPLET [ARGUMENT]...
APPLET [ARGUMENT]...       # through a rustbox symlink
```

Shared parsing, diagnostics, locale, filesystem, process, and output machinery
is linked once.  Separate binaries may be produced temporarily only as test or
translation fixtures.

## Bootstrap

```sh
python3 scripts/fetch_upstreams.py
python3 scripts/verify_signatures.py
cargo test
cargo build --profile size
```

See `docs/WORKFLOW.md` for the normalization, translator selection, repair
scoring, and correctness gates.

## Current progress

| Upstream | Inventory | Pinned source oracle | Hybrid canonical parity | Integrated Rust applets |
|---|---:|---:|---:|---:|
| GNU Coreutils 9.12 | 108 | 108 | 106 | 106 |
| util-linux 2.42.4 | 155 | 155 | 154 | 154 |
| GNU M4 1.4.21 | 1 | 1 | 1 | 1 |
| pkgconf 3.0.11 | 5 | 5 | 5 | 5 |
| File 5.48 | 1 | 1 | 1 | 1 |
| GNU patch 2.8 | 1 | 1 | 1 | 1 |
| GNU sed 4.10 | 1 | 1 | 1 | 1 |
| GNU Diffutils 3.12 | 4 | 4 | 4 | 4 |
| GNU Grep 3.12 | 3 | 3 | 3 | 3 |
| GNU bc 1.08.2 / dc 1.5.2 | 2 | 2 | 2 | 2 |
| attr 2.6.0 | 3 | 3 | 3 | 3 |
| acl 2.4.0 | 3 | 3 | 3 | 3 |
| LZ4 1.11.1 | 4 | 4 | 4 | 4 |
| GNU Gzip 1.14 | 14 | 14 | 14 | 14 |
| Less 710 | 2 | 2 | 2 | 2 |
| XZ Utils 5.8.4 | 23 | 23 | 23 | 23 |
| zstd 1.5.7 | 6 | 6 | 6 | 6 |
| GNU tar 1.35 | 2 | 2 | 2 | 2 |
| Ncurses 6.6 | 11 | 11 | 11 | 11 |
| GNU Findutils 4.10.0 | 4 | 4 | 4 | 4 |
| GNU Gawk 5.4.0 | 3 | 3 | 3 | 3 |
| Flex 2.6.4 | 3 | 3 | 3 | 3 |
| Bison 3.8.2 | 2 | 2 | 2 | 2 |
| curl 8.23.0 | 2 | 2 | 2 | 2 |
| GNU Inetutils 2.8 | 26 | 26 | 26 | 26 |
| Kmod 34.3 | 7 | 7 | 7 | 7 |
| Procps-ng 4.0.7 | 20 | 20 | 20 | 20 |
| Shadow 4.20.4 | 32 | 32 | 32 | 32 |
| IPRoute2 7.3.0 | 21 | 21 | 21 | 21 |
| E2fsprogs 1.47.4 | 32 | 32 | 32 | 32 |

The Coreutils oracle and its local test evidence are recorded in
`evidence/coreutils-9.12-oracle.json`.  The complete canonical static-analysis
baseline is in `evidence/coreutils-9.12-static-analysis.json`; translation and
hybrid evidence for the verified batches is in
`evidence/coreutils-9.12-c2rust-small-01.json`,
`evidence/coreutils-9.12-c2rust-small-02.json`,
`evidence/coreutils-9.12-c2rust-small-03.json`,
`evidence/coreutils-9.12-c2rust-small-04.json`,
`evidence/coreutils-9.12-c2rust-small-05.json`,
`evidence/coreutils-9.12-c2rust-small-06.json`,
`evidence/coreutils-9.12-c2rust-small-07.json`,
`evidence/coreutils-9.12-c2rust-small-08.json`,
`evidence/coreutils-9.12-c2rust-small-09.json`,
`evidence/coreutils-9.12-c2rust-small-10.json`,
`evidence/coreutils-9.12-c2rust-small-11.json`,
`evidence/coreutils-9.12-c2rust-small-12.json`,
`evidence/coreutils-9.12-c2rust-small-13.json`,
`evidence/coreutils-9.12-c2rust-small-14.json`,
`evidence/coreutils-9.12-c2rust-small-15.json`,
`evidence/coreutils-9.12-c2rust-small-16.json`,
`evidence/coreutils-9.12-c2rust-small-17.json`,
`evidence/coreutils-9.12-c2rust-small-18.json`,
`evidence/coreutils-9.12-c2rust-small-19.json`,
`evidence/coreutils-9.12-c2rust-small-20.json`,
`evidence/coreutils-9.12-c2rust-small-21.json`,
`evidence/coreutils-9.12-c2rust-small-22.json`, and
`evidence/coreutils-9.12-c2rust-small-23.json`.  All 106 applets in scope under
the no-SELinux policy have reached hybrid canonical parity and are integrated.
Both `chcon` and `runcon` are excluded because their purpose is SELinux policy
management.  An oracle-built applet is not marked complete in the inventory
below; completion is reserved for translated Rust that has reached canonical
behavioral parity through the multicall interface.

The signed util-linux oracle is recorded in
`evidence/util-linux-2.42.4-oracle.json`.  Its 155 public names comprise 132
canonical executables and 23 upstream aliases.  The build explicitly excludes
SELinux, systemd, audit, udev, Python bindings, PAM lastlog integration, and
`lastlog2` (`liblastlog2` / `libsqlite3`) under the no-SQLite policy while
retaining classic Shadow `lastlog` and ordinary non-SELinux implementations,
including `mkfifo`-like filesystem functionality elsewhere in Rustbox.
`setpriv` and the legacy `raw` utility are deliberately enabled rather than
silently omitted.
The paired Clang/GCC command inventory is recorded in
`evidence/util-linux-2.42.4-compdb.json`.  Translation, normalization,
hybrid-link, differential, upstream-test, and Valgrind evidence for all
fourteen batches is in `evidence/util-linux-2.42.4-c2rust-small-01.json`,
`evidence/util-linux-2.42.4-c2rust-small-02.json`,
`evidence/util-linux-2.42.4-c2rust-small-03.json`,
`evidence/util-linux-2.42.4-c2rust-small-04.json`,
`evidence/util-linux-2.42.4-c2rust-small-05.json`,
`evidence/util-linux-2.42.4-c2rust-small-06.json`,
`evidence/util-linux-2.42.4-c2rust-small-07.json`,
`evidence/util-linux-2.42.4-c2rust-small-08.json`,
`evidence/util-linux-2.42.4-c2rust-small-09.json`,
`evidence/util-linux-2.42.4-c2rust-small-10.json`,
`evidence/util-linux-2.42.4-c2rust-small-11.json`,
`evidence/util-linux-2.42.4-c2rust-small-12.json`,
`evidence/util-linux-2.42.4-c2rust-small-13.json`, and
`evidence/util-linux-2.42.4-c2rust-small-14.json`.  All 154 in-scope
util-linux applets have reached hybrid canonical parity and are integrated.

The single combined executable and its collision-isolation manifest are
recorded in `evidence/rustbox-multicall.json`.  One binary dispatches all 498
distinct public names (106 Coreutils, 154 util-linux applets, GNU M4, five
pkgconf names, File, GNU patch, GNU sed, four GNU Diffutils applets, and GNU
Grep's three public names, GNU bc and dc, attr's three tools, plus chacl,
getfacl, and setfacl, plus LZ4's four public names, Less and lessecho, and all
fourteen GNU Gzip interfaces, all 23 XZ Utils names, zstd's six public names,
GNU `tar` and `rmt`, eleven Ncurses names including native
`ncursesw6-config`, GNU Findutils' `find`, `xargs`,
`locate`, and `updatedb`; `kill` is shared and `util-linux-kill` remains
available explicitly, GNU Gawk's `gawk`, `awk`, and native `gawkbug`, and
Flex's `flex`, `flex++`, and native `lex` compatibility frontend, and GNU
Bison's `bison` and native `yacc` compatibility frontend, curl and its
native `curl-config` frontend, plus all 26 GNU Inetutils programs; Inetutils
`hostname` and `logger` use the explicit `inetutils-hostname` and
`inetutils-logger` names to preserve existing dispatcher precedence, plus all
seven Kmod frontends: `kmod`, `depmod`, `insmod`, `lsmod`, `modinfo`,
`modprobe`, and `rmmod`, plus all 20 Procps-ng programs; `kill` and `uptime`
retain GNU Coreutils precedence while `procps-kill` and `procps-uptime` expose
the Procps-ng implementations explicitly, plus all 32 Shadow names; the eight
names already owned by util-linux are available as `shadow-chfn`,
`shadow-chsh`, `shadow-login`, `shadow-newgrp`, `shadow-nologin`, `shadow-su`,
`shadow-vigr`, and `shadow-vipw`), plus all 21 IPRoute2 public names: 18
translated engines, the `ctstat` and `rtstat` aliases, and native in-process
`routel`, plus all 32 E2fsprogs names: 20 translated engines, eight canonical
aliases, and four native generator/scrub frontends).  It passes all 884
help/version oracle comparisons, all 14,022 cases in the 38 original batch
differential harnesses, and M4's full 242-check language suite, stack-overflow
check, 108-case differential suite, and Valgrind.  Pkgconf also passes all 429
CLI fixture checks, 55 exact differential comparisons, and Valgrind through
the unified dispatcher.  Sed passes its complete 362-case upstream replay,
30 exact differential comparisons, and Valgrind through the same dispatcher.
Diffutils passes its complete 377-case upstream replay, 48 exact differential
comparisons, and resource checks through the same dispatcher.  Grep passes
its complete 443-case upstream replay, 36 exact differential comparisons, and
the canonical allocation lifecycle through the same dispatcher.  GNU bc and
dc pass all 18 shipped arbitrary-precision workloads, 46 exact differential
comparisons, and canonical allocation lifecycles through the same dispatcher.
Attr's three tools retain their upstream result, 22 exact differential cases,
and canonical allocation lifecycles through the same dispatcher.  ACL's three
tools retain 13 upstream passes and two canonical NFS expected failures, all
30 state-aware differential cases, and leak-free translated allocation
lifecycles through the same dispatcher.  LZ4 passes all 27 byte-and-filesystem
differential cases, its complete upstream essentials suite, and leak-free
resource checks through the same dispatcher.  GNU Gzip's translated native
engine and thirteen native frontend names pass all 108 relevant byte,
filesystem, failure, help, and version
comparisons and emit byte-identical compressed streams.  The Gzip engine and
comparison frontends have zero lost bytes; `zgrep` matches GNU Grep's canonical
allocation lifecycle exactly, while `zmore` frees every allocation in its
internal Gzip-to-`more` pipeline and `zless` does the same through the
integrated Less engine; `znew` also frees every allocation while
recompressing.  `gzexe` emits the exact canonical 932-byte launcher, executes
and decompresses its result, and frees all allocations.  XZ Utils adds all 23
physical, compatibility, comparison, search, and pager names without installing
its shell scripts.  Its native frontends pipe the translated XZ engine into the
already integrated Diffutils, Grep, Less, and util-linux `more` implementations.
All 70 public comparisons pass, `.xz` compression is byte-identical,
decompression matches, and Valgrind reports zero errors and no lost bytes.  The
GNU Gawk's three integrated names pass all 26 engine behavioral comparisons,
including CSV, MPFR, NUL input, redirection, and translated extension loading,
plus six stateful `gawkbug` editor, mail, and recovery workflows.
The zstd native engine and native `zstdgrep`/`zstdless` frontends pass all 17
public comparisons, emit byte-identical frames, and free every allocation in
both Valgrind directions.  GNU tar and rmt add all 18 archive, extraction,
compression-personality, and remote-protocol comparisons plus four zero-error,
zero-loss Valgrind paths.  Their ACL calls resolve to Rustbox's translated ACL
archive, including Coreutils' existing ACL consumers, and `libacl.so` is absent
from the ELF dependency set.  Flex adds all three public names with all 114
upstream tests, 14 generator/scanner comparisons, three frontend comparisons,
and four leak-free resource paths.  GNU Inetutils adds all 26 clients and
daemons with 133/133 exact behavioral comparisons and 26 clean Valgrind paths.
Kmod adds all seven frontends from a complete 26-source stable translation with
no canonical C residue; all 25 command and module-fixture comparisons pass and
all seven multicall Valgrind paths are clean.
Procps-ng adds all 20 programs from a complete 49-source translation with no
canonical C residue; all 51 canonical comparisons pass and all 20 resource
paths match their canonical baselines.  Shadow adds all 32 public names from a
complete 196-source strict translation with no canonical C residue; all 79
canonical comparisons and all 32 resource paths pass through the combined
binary.  IPRoute2 passes all 66 global canonical comparisons, including six
real-kernel `routel` cases, and all 21 Valgrind paths; exact integration
evidence is in `evidence/iproute2-7.3.0-multicall.json`.  The resulting
E2fsprogs integration passes 112/112 canonical comparisons and all 32
Valgrind paths; its 20 private namespaces rename 8,126 symbols after removing
3,966 byte-identical Rust runtime members already provided by Procps-ng.
Exact evidence is in `evidence/e2fsprogs-1.47.4-multicall.json`.  The resulting
499-name executable is 42,464,504 bytes unstripped and 24,979,344 bytes
stripped. Sharing the Coreutils runtime with Gzip saved 289,264 stripped
bytes. The linker compares 328 archive members byte-for-byte before sharing
them. The exact hashes and
section/link evidence are recorded in `evidence/rustbox-multicall.json`.
`chcon` and `runcon`
remain absent, and the linked binary has no SELinux or systemd dependency.

The final Rustbox executable is required to be self-contained: utility
implementations and any required support code must be linked into the one
multicall artifact, with no runtime dependency on package shared libraries.
The release gate will require a fully static ELF with no `DT_NEEDED` entries;
dynamic canonical builds remain permitted only as independent test oracles.
Pointer removal is underway alongside static-link work. The later
`no_std` migration has its own compatibility gates.

### Post-applet hardening queue

The pointer-removal goal covers **all 499 public Rustbox applet names**. The next two packages account for **261** of them (106 GNU Coreutils and 155 util-linux). The other **238** remain in scope. Here `kill` selects GNU Coreutils and `util-linux-kill` selects util-linux.

The 15 IPRoute2 prefix-matcher engines passed their canonical checks on one multicall executable. GNU Coreutils wave 1 has started its source audit across **100 public applet names and 18 compiler archives**, using the 522,170-occurrence selection. Each compiler archive belongs to one group, including its aliases. The remaining six Coreutils names follow, then the two util-linux groups. [Routing executable and command checks](evidence/iproute2-prefix-match-arpd-dcb-devlink-dpll-genl-ifstat-ip-lnstat-netshaper-nstat-rtacct-rtmon-ss-tc-vdpa.json) · [Compiler selection](evidence/cascaded-source-522170.json).

| Order | Package | Public names | Compiler archives | Canonical cases per compiler |
| --- | --- | ---: | ---: | ---: |
| 1 | GNU Coreutils 9.12 | 100 | 18 | 12,080 |
| 2 | GNU Coreutils 9.12 | 6 | 6 | 1,170 |
| 3 | util-linux 2.42.4 | 100 | 10 | 554 |
| 4 | util-linux 2.42.4 | 55 | 4 | 218 |

The 549,566-occurrence source selection contains **549,470 parsed raw-pointer types** across 4,908 compiler inputs. Cast destinations account for 142,986, struct and union fields for 141,340, and foreign declarations for 77,653. The scan for repeated C ABI functions with a dereference and an offset call found 620 function groups accounting for 45,766 pointer types. These groups identify shared code for review. [All 30 packages by syntax context](evidence/ffi-pointer-contexts-549566.json) · [Repeated functions and compiler locations](evidence/ffi-repeated-pointer-functions-549566.json).

Record separately which changes replace unsafe traversal with checked access, which remove repeated declarations, and which still need an unsafe C interface. The per-group case counts above are the planned GCC and Clang suite sizes. Run `python3 scripts/package_pointer_batches.py --check batches/package-pointer-queue.json --control LINK` to resolve or recheck all 38 compiler inputs. [Applet membership and archive groups](batches/package-pointer-queue.json).

For each wave, `python3 scripts/audit_package_pointer_wave.py CONTROL SELECTION batches/package-pointer-queue.json OUTPUT --wave N` replays the selected sources and reports raw-pointer types by syntax context, including foreign declarations. It ranks C-ABI functions with dereferences and offset calls for manual review. These source counts identify candidates. Archive and command comparisons establish which replacements reached an executable. [Wave audit](scripts/audit_package_pointer_wave.py). The Linux command verifier checks every archive slot against a single physical executable and exercises every planned case with both compiler oracles. [Whole-wave command verifier](scripts/verify_package_pointer_wave.py).

Run `python3 scripts/build_package_pointer_wave.py CONTROL SELECTION batches/package-pointer-queue.json OUTPUT --wave N` to apply the verified GNU option formatter and help lookup, or the util-linux exclusive-option checker, to the eligible archives in that wave. Each batch shares its cold-build directory with the individual archive jobs. The command prints the compiler selection to pass to the whole-wave verifier. `OUTPUT/plan.json` records which archives already include the bounded implementation and which fall outside its source ranking. Other raw pointers remain in scope. [Wave builder](scripts/build_package_pointer_wave.py).

Run `python3 scripts/run_package_pointer_wave.py CONTROL SELECTION batches/package-pointer-queue.json EMPTY_SELECTION LINK_LOG OUTPUT --wave N` to build and test the complete wave. The runner looks up a tested executable with matching archive bytes. When the wave changes those bytes and needs a new link, it links the affected archives together. Both canonical compilers then check every archive in the wave. `OUTPUT/qualified-wave.json` records the source selection, executable hash and command results. [Package runner](scripts/run_package_pointer_wave.py). The six-name Coreutils wave passed 2,340 comparisons and the 55-name util-linux wave passed 436 on previously linked executables. A regression interrupted the run after a successful batch and resumed it under both compilers. The runner verified the saved report bytes, executable and invocation before reuse. Corrupt reports triggered fresh comparisons. [Canonical results and restart checks](evidence/package-wave-command-runner.json).

All **499 public names** are integrated. The fully tested Linux x86-64 executable has **564,710 raw-pointer type occurrences** in its compiler sources and is **24,996,400 bytes stripped**. It passed **884 dispatch checks, 14,022 public comparisons and 18,614 canonical comparisons**. Its applets link from static Rust archives. The executable uses the Linux dynamic loader and has 34 direct shared-library dependencies. [Pointer census and test results](evidence/compatible-physical-public-564710-6365e3945367.json) · [ELF size and runtime dependencies](evidence/ffi-physical-566892-6365e3945367be68.json).

The glibc 2.44 static trial passed all 884 dispatch checks and 33 of 38 public batches. GNU locale handling and the util-linux `su` and `runuser` commands still differ from their canonical binaries. [Static public suite](evidence/static-glibc-four-public.json).

Subsequent archive builds brought the combined compiler-source count to **519,295**. Both affected debugfs archives passed the canonical Unicode and filename comparisons after one private Rust trie symbol disappeared from their link inputs. [Compiled source and archive hashes](evidence/cascaded-source-519295.json) · [Debugfs archive checks](evidence/debugfs-private-trie-namespace.json) · [Combined pointer checkpoints](#combined-pointer-checkpoints).

The static-link trial now has archives for all 38 explicit system libraries. Locally built libeconf and libxtables supplied all 147 public symbols checked against the installed shared libraries, and all 24 ABI probes passed. Grouping the system archives reduced unresolved symbols from 38 to 24. That first grouped link exposed seven colliding definitions. The fully tested executable above continues to use 34 shared libraries. [Provider and linker evidence](evidence/multicall-static-link-providers.json).

The next full link resolved the seven collisions and two private ACL symbol collisions that appeared when libarchive pulled in libacl. There are **zero duplicate definitions** and **13 unresolved GSS symbols** in this trial. Public API tests covered 612 getopt comparisons, 16 obstack callback executions, 16 ACL comparisons including filesystem round trips, and the xtables and libbpf entry points under GCC and Clang. Three independently prepared static archives matched byte for byte. [Link diagnostics, archive members and tests](evidence/multicall-static-symbol-bindings.json).

The outstanding GSS calls come from libtirpc. The matching Ubuntu Kerberos client uses libkeyutils for kernel credential caches. The local static build uses the matching development archive and checked both keyring calls during configuration. The shared-library oracle passed **48** GSS name and mechanism cases across GCC and Clang. [Pinned inputs](batches/static-gss-client-sources.sha256) · [Linux client build](scripts/build_static_gss_client.sh) · [Canonical GSS results](evidence/static-gss-client-oracle.json).

To replay the complete Linux link, build the five GSS client archives, run `tests/static-link-bindings/gss.py --providers DIR BUILD` in the same build image, and save its JSON output. Then pass `--prepared-bindings --gss-provider-dir DIR --gss-test-receipt FILE` to the link driver. The driver checks the 48 canonical results and the seven archive hashes before and after linking. [Link driver](scripts/probe_multicall_static_link.py) · [System archive hashes](batches/static-gss-system-archives.sha256).

The isolated-root fixture covers 16 applets in both dispatch modes, including standard input, file input, output bytes and unsuccessful exit statuses. Both control runs reproduced all 34 expected results. A fully static candidate must match those results and the GSS oracle before the public-suite driver accepts its ELF hash. [Control output and cases](evidence/static-multicall-root-control.json) · [Public-suite driver](scripts/verify_static_public.py).

For this trial, rebuild libeconf with `CFLAGS=-Dread_file=rustbox_static_econf_read_file`. Put that archive and the verified libxtables archive in a directory and run `python3 scripts/prepare_static_link_bindings.py DIRECTORY` in the pinned Linux image to add libc, libbpf and libacl. The Linux link probe accepts `--prepared-bindings`. [Archive preparation](scripts/prepare_static_link_bindings.py) · [Public ABI fixtures](tests/static-link-bindings).

To reproduce the provider builds in the Linux image, enable authenticated Ubuntu Noble `deb-src` indexes for `main` and `universe` and run `apt-get source --download-only libeconf=0.6.1+dfsg1-1 iptables=1.8.10-3ubuntu2`. In a fresh build container run `sh scripts/build_static_link_providers.sh SOURCE_DIR OUTPUT_DIR`, then `python3 tests/static-link-providers/check.py OUTPUT_DIR`. The script checks all six downloaded files. Both providers now reproduce byte-for-byte in independent builds. Giving GCC a stable LTO seed per C file made libeconf reproducible. Both rebuilt provider sets also matched all 24 ABI probes. [Source checksums](batches/static-link-provider-sources.sha256) · [Linux link probe](scripts/probe_multicall_static_link.py).

Archive selection checks the compiler recipes for the earlier bounded parser, routing, formatter and filesystem implementations. This applies to byte-identical replacements and changed archives entering a physical link. For example, an older `debugfs` build removed 1,573 more pointer occurrences than the ACL build but lost its bounded ACL conversion and directory-tail walk. Its private-helper cleanup needs to be reapplied to the current source before the gains can be combined. [Selection checks](scripts/recount_identical_ffi.py) · [Changed-archive regression](tests/stronger-archive-selection.py).

Each native source recount reuses a content-addressed copy of each Rust syntax scanner for that run. On the 82-archive selection this reduced Cargo build invocations from **209 to 14** while reproducing the complete compiler manifest byte for byte. [Scanner counts and manifest hash](evidence/ffi-census-scanner-reuse.json).

Rebuilding all 18 IPRoute2 linker archives from their pinned inputs reproduced the complete control ELF byte for byte. One cached `rdma` archive differed in an unused Rust standard-library object. The grouped linker can reconstruct that archive and mount it read-only. It still checks each archive checksum and reproduces the full control executable before testing a candidate. [Rebuild script](scripts/reproduce_iproute2_link_inputs.py) · [Per-engine hashes and linker map evidence](evidence/reproduced-iproute2-link-inputs.json).

In the pinned Linux image, Clang resolves static archives for 36 of the 38 explicit library arguments in the multicall link. `libeconf.a` and `libxtables.a` are missing. Transitive static dependencies still need a complete trial link. Pass `--linker-log LOG` to the ELF audit to reproduce these lookups. [Checked search results and archive hashes](evidence/multicall-static-archive-inputs.json).

GNU Coreutils 9.12 also ships `libstdbuf.so` for the dynamically linked
child that `stdbuf` launches. A copy of the multicall executable by itself
could not run `stdbuf -o0`: canonical Coreutils and Rustbox both returned
125 with the helper missing. With the same 20,176-byte canonical helper
installed, all 750 cases in Coreutils batch 04 passed. A child-process
probe also observed the requested unbuffered, line-buffered and fully
buffered modes through both invocation paths. The final single-file
release still needs to supply this resource.
[Relocation and child buffering results](evidence/coreutils-stdbuf-relocation.json)

On the pre-FDB-hardening x86-64 Linux build, GNU ld packed relative relocations (DT_RELR)
reduce the stripped ELF from 25,216,304 to 23,836,024 bytes and preserve PIE.
This optional build requires a loader providing `GLIBC_ABI_DT_RELR`. The
experiment replays the link map and checks that a control link reproduces
the stripped default binary's SHA-256. The packed binary reproduced SHA-256
`08e4f880c1c1d2188d9dc868b83bed252b0e945be300edf8d4edecced6175bbf`
on two links and passed 884 dispatcher comparisons, 112 E2fsprogs
comparisons, and 32 E2fsprogs Valgrind checks. Run it from the repository root with
a fresh output directory.

```sh
RUSTBOX_TOOL_IMAGE=rustbox-e2fsprogs:2026-11-24 scripts/run_tool.sh \
  python3 /work/scripts/measure_packed_relocations.py \
  /rustbox-coreutils/canonical-clang-no-security-compdb /work/work/analysis/packed
scripts/test_rustbox_multicall.sh /work/work/analysis/packed/rustbox /work/work/analysis/packed/dispatch.json
scripts/test_e2fsprogs_multicall.sh /work/work/analysis/packed/rustbox
```

1. Eliminate all remaining package shared-library dependencies and require a
   fully static multicall ELF with zero `DT_NEEDED` entries.
2. Measure archive, section, symbol, relocation, and reachable-code costs;
   consolidate duplicate runtimes and apply release LTO, section GC, and
   symbol-visibility controls before setting the final size budget.
3. Remove translated raw pointers and `unsafe` incrementally behind the same
   canonical behavior gates used during translation.
4. Replace `std` with Rustbox-owned `no_std` facilities without changing the
   applet ABI or observable behavior.
5. Re-run every upstream suite, differential case, sanitizer, analyzer,
   Valgrind, static-link, and stripped-size gate on the hardened artifact.

#### Pointer removal progress

The target across all 499 public names is zero raw pointers in Rustbox-owned
production code, including the generated applet code and ABI adapters.
Count residual adapters explicitly. Track shared implementations by their
actual callers and verify the final linked executable before recording a
production reduction. [Latest combined compiler counts and archive evidence](#combined-pointer-checkpoints)

The default 499-name Linux executable uses verified private-helper cleanups
for 89 linked Rust archives. These cover the 20 E2fsprogs, 18 IPRoute2 and
26 GNU Inetutils engines and 25 other package archives. A second compiler pass
removed additional helpers in 58 of those archives. The declaration cleanup
covers 89 archives, including 20 E2fsprogs engines. Across the linked applet
sources the raw-pointer type count fell from **1,379,960 to 747,302**.
Counting byte-identical Rust files once gives **528,925** remaining occurrences.
136 applets (all 106 non-SELinux GNU Coreutils 9.12 applets — `true`, `false`, and batches 01–23 with `runcon` excluded — plus 30 `util-linux 2.42.4` batches 01–03 applets) are now certified pointer-free in `#![no_std]` `#![forbid(unsafe_code)]` Rust backed by Lean 4 proofs.

Development builds have separate compiler counts. This query reports the lowest
verified source count separately for the original, five-package and ten-package
Linux executables. Each row identifies its compiler census and executable.

```sh
jq -n --slurpfile public evidence/dsfield-optimized-expanded-public.json \
      --slurpfile grouped evidence/five-package-unused-types-multicall.json \
      --slurpfile ten evidence/ten-package-unused-types-686133.json '
  [inputs | select(.counts.all.after)
   | (if .binary_sha256 == $public[0].binary_sha256 and
        (.candidate_link_sha256 or .layers.shared_leaf_layouts.candidate_link_sha256
         or (.compiler_selection_sha256 and .public_evidence_sha256))
     then "original"
     elif .binary_sha256 == $grouped[0].commands.binary_sha256 and
          .canonical_comparisons == $grouped[0].commands.comparisons
     then "five-package"
     elif .candidate_binary_sha256 == $ten[0].commands.binary_sha256 and
          .canonical_comparisons == $ten[0].commands.comparisons
     then "ten-package"
     else empty end) as $build
   | {build: $build, remaining: .counts.all.after, evidence: input_filename}]
  | group_by(.build) | map(min_by(.remaining))
' evidence/dsfield-*.json evidence/current-foreign-declarations-*.json evidence/five-package-*.json evidence/ten-package-projected-*.json
```

To combine existing compiler receipts on a saved executable, run
`python3 -B scripts/optimize_pointer_selections.py RELEASE.json NEW_DIRECTORY --shared-va-list-layouts VA.json --closed-inline-groups HELPERS.json --shared-scalar-ffi ABI.json`.
Each flag accepts multiple manifests. Earlier verified layers can stay fixed in the input release. Optimizing the three later declaration and layout layers together left **703,346** raw-pointer type occurrences on the tested executable. [Fixed-parent census](evidence/dsfield-fixed-parent-optimized.json) The tool tries compatible combinations for each archive, checks the selected archive bytes, and recounts the full compiler inputs. The output contains a manifest for each selected layer and the before-and-after counts in `results.json`. Its optimization target is the total across compiler inputs. The report also gives the count with identical files counted once.

For private C variadic functions, `python3 -B scripts/rank_scalar_ffi.py LINK --variadic > RANKING` locates repeated declarations with the same fixed parameters and return type. `python3 -B scripts/batch_closed_inlines.py LINK RANKING OUTPUT --variadic-ffi` cold-builds both versions of each archive. Pass `--shared-variadic-ffi MANIFEST` first when combining it with earlier layers in the multicall builder. Sharing declarations reduces repeated raw-pointer types in the compiler inputs. The underlying C calls still take pointers.

The 36-archive native-string release at `daff5c9` had 878,920 lexical
occurrences. Parsing all 4,908 compiler inputs found 878,824 raw-pointer
types and 96 additional textual matches outside those parsed types. Across
2,937 distinct inputs the parser found 630,286 types. The parser reads the
source before macro expansion. These counts describe source types and give
no measure of how often a pointer is dereferenced at runtime.

| Where the parsed type occurs | 36-archive release (`daff5c9`) | 123-archive release (`51c7a90`) |
|---|---:|---:|
| Destination of a cast | 363,624 | 239,708 |
| Struct, union or enum field | 171,770 | 171,770 |
| Foreign declaration | 132,832 | 132,832 |
| Defined function signature | 111,477 | 111,477 |
| Pattern type annotation | 51,622 | 51,622 |
| Type alias | 25,826 | 25,826 |
| Generic argument outside the other contexts | 11,308 | 11,308 |
| Static or constant type declaration | 10,365 | 10,365 |
| **Total parsed types** | **878,824** | **754,908** |

In the 36-archive release, IPRoute2 accounted for 100,120 cast-destination types. In E2fsprogs the
largest category was fields at 62,033, followed by 55,074 cast-destination
types. Run `python3 -B scripts/count_pointer_contexts.py LINK` to repeat the
classification for a saved multicall link report.
[Const and mutable types by package](evidence/rustbox-pointer-contexts-native-36.json)

After the native-string build expanded to 123 archives, the same parser
found 754,908 pointer types. All 123,916 additional removals
were cast destinations. Fields, foreign declarations and defined function
signatures retained their previous counts. The lexical audit found
755,004 occurrences, including 96 outside parsed types.
[Expanded release by source context](evidence/rustbox-pointer-contexts-native-expanded.json)

IPRoute2’s protodown reason lookup now has a 32-slot Rust table and a synchronized reverse-lookup cache. The helper preserves the canonical cache update after a failed numeric conversion, raw configuration bytes, output truncation and errno. It passed **5,515 lookups per canonical compiler** across five configuration profiles, including five Memcheck runs. Replaying the edit on all 18 selected engine sources removed eight explicit pointer types per engine, 144 in total. The counts enter the grouped inventory after the engine archives qualify. Run `python3 scripts/test_iproute2_protodown.py` for the local Linux comparison or add `--archive ARCHIVE` to check a compiled engine. [Canonical lookup and memory checks](evidence/iproute2-protodown-standalone.json) · [Source hashes for the 18 engines](evidence/iproute2-protodown-selected-sources.json)

All 18 IPRoute2 engines can combine that lookup change with shared glibc `FILE` definitions in the same build. Source replay found **7,632 fewer pointer occurrences** beyond the existing device-group and route-table changes, comprising 144 in the protodown implementation and 7,488 in repeated fields. The public `ip link` parser baseline covers 55 commands per canonical compiler across the same five configurations. Each command ends at argument validation before any link update. The cold archive and multicall qualifications are tracked separately. [Composed compiler-input hashes](evidence/iproute2-protodown-stdio-source.json) · [Canonical public command outputs](evidence/iproute2-protodown-public-oracles.json)

Reproduce the source counts with `python3 scripts/rank_iproute2_protodown.py CONTROL SELECTION STDIO_RANKING`. Use `python3 scripts/qualify_iproute2_group_route_tables.py CONTROL OUTPUT ENGINE --parent-selection SELECTION --protodown --shared-stdio` to build and compare one entire engine with both canonical compilers.

The 653,181-occurrence compiler selection contains **9,188 repeated pointer fields in C structs** across 102 archives and 28 packages. Explicit source trials on curl, Gawk, bc and two Coreutils archives removed **3,119 field declarations** by sharing one parsed Rust definition per layout inside each archive. These edits preserve the underlying C pointer fields and ABI. The first cold-build group covers the two Coreutils archives and bc, totaling 98 repeated fields. The grouped census records each archive after compilation and source replay. [Package counts and source trials](evidence/ffi-selected-leaf-layouts.json)

Run `python3 scripts/rank_selected_leaf_layouts.py CONTROL SELECTION > ranking.json` to reproduce the ranking. Run `python3 scripts/build_ffi_literal_batch.py CONTROL SELECTION ranking.json OUTPUT --shared-leaf-layouts --only-archive ARCHIVE` to compile a selected group. Repeat `--only-archive` for each member. The build checks the complete declarations and parsed field types before sharing them. Each group can resume from its verified archive receipts.

Add `--also-share-leaves` to a literal or FILE batch to apply the leaf-struct changes before the same cold compile. Source replay of all applicable passes on four archives yielded 12,068 fewer occurrences in curl, 7,427 in Shadow, 5,277 in Zstd and 764 in Gawk. Those 25,536 include the earlier literal, declaration and FILE opportunities. The Linux ABI check compared sizes, alignments and all 40 field offsets and widths of five public curl records against the canonical curl headers with GCC and Clang. [Combined source receipts](evidence/ffi-leaf-composed-source.json) · [Canonical curl ABI results](evidence/ffi-leaf-curl-canonical-abi.json)

E2fsprogs uses a bounded Rust table for ext filesystem OS names in the debugfs, dumpe2fs, mke2fs and tune2fs candidate sources. The implementation preserves the caller-owned C allocation and locale-aware comparison. It passed **35,024 canonical comparisons** across GCC, Clang, the C locale and C.UTF-8, including allocator failure and independent ownership of successive results. Both compiler comparisons also passed Memcheck. Source replay removed 44 pointer occurrences across four engines. When checked literals run first, 36 additional occurrences belong to the table change. The combined passes reduce the pinned source inputs by 9,138. [Canonical comparison](evidence/e2fsprogs-os-names-oracle.json) · [Per-engine source receipts](evidence/e2fsprogs-os-names-source.json)

Run `python3 scripts/test_e2fsprogs_os_names.py` for the standalone check. Run `python3 scripts/qualify_e2fsprogs_os_names.py CONTROL PRIOR_ARCHIVE_DIRECTORY OUTPUT` to compile and test the table and remaining leaf layouts on an existing compiler receipt.

The pre-change debugfs archive passed the same 35,024 comparisons and both Memcheck runs with the checksum objects from its production link. [Compiled debugfs baseline](evidence/e2fsprogs-os-names-debugfs-baseline.json)

On the 533,894-occurrence selection, the same scanner found **619 repeated traversal functions** containing **43,685 raw-pointer type occurrences**. The earlier scan found 662 and 56,523 respectively. These totals include the pointers on each function’s C boundary as well as its implementation. The two rankings let us identify shared work that still exists in the selected compiler sources. [Updated ranking and source hashes](evidence/ffi-repeated-pointer-functions-533894.json).

On the 652,515-occurrence selection, **662 repeated C function bodies contain 56,523 raw-pointer type occurrences** across their compiled copies. This ranking covers top-level C ABI functions that contain both an explicit dereference and an `offset` or `wrapping_offset` method call. It groups exact function bytes within each package. The most repeated is glibc’s ancillary-message iterator `__cmsg_nxthdr`, including 434 copies in IPRoute2 and 238 in curl. The ranking measures where a shared algorithm can be audited once and tested across its callers. Run `python3 scripts/rank_pointer_functions.py CONTROL SELECTION` to regenerate it. [Counts and compiler source locations](evidence/ffi-repeated-pointer-functions.json)

The grouped selection with 653,404 textual occurrences contains **653,308 parsed raw-pointer types** across 4,908 compiler inputs. Cast destinations account for 222,844, data fields for 152,741, defined function signatures for 106,900 and foreign declarations for 80,583. The same sources contain 96 textual matches outside parsed types. E2fsprogs accounts for 163,504 parsed occurrences and IPRoute2 for 99,714. Run `python3 scripts/count_pointer_contexts.py CONTROL --selection SELECTION` to repeat the classification. [All categories and package totals](evidence/ffi-pointer-contexts-653404.json)

The IPRoute2 `ss` pilot replaces the netlink protocol name table and removes
315 raw-pointer type occurrences from its compiler-selected Rust module.
The parent archive rebuilt byte-for-byte. Under empty, vendor, local and
malformed configurations, the candidate matched IPRoute2 7.3.0 on 21,860
forward/reverse lookups and 48 public `ss` invocations. Four Valgrind runs
passed. The release totals below count substitutions after multicall
integration. [Pilot evidence](evidence/iproute2-netlink-protocols-pilot.json)

| Production change | Raw-pointer type occurrences removed |
|---|---:|
| IPRoute2 nested FDB decoder and its buffer changes | 12 |
| Three shared E2fsprogs checksum implementations, including their remaining raw ABI adapters | 4,832 |
| Compiler-verified removal of unused private helpers across all 20 E2fsprogs engines | 181,096 |
| Compiler-verified removal of unused private helpers across all 18 IPRoute2 engines | 41,619 |
| Compiler-verified removal of unused private helpers across all 26 GNU Inetutils engines | 18,487 |
| Compiler-verified removal of unused private helpers in curl 8.23.0 | 7,833 |
| Compiler-verified removal of unused private helpers in GNU gzip 1.14 | 1,023 |
| Compiler-verified removal of unused private helpers in XZ Utils 5.8.4 | 7,075 |
| Shared E2fsprogs bitmap counter, including its raw ABI argument | 77 |
| Compiler-verified removal of unused private helpers in GNU bc, GNU Findutils, LZ4 and ncurses | 13,777 |
| Compiler-verified removal of unused private helpers in zstd command-line modules | 498 |
| Compiler-verified removal of unused private helpers across 17 further package archives (breakdown below) | 41,548 |
| Second-pass private-helper removal across 15 linked archives | 5,459 |
| Second-pass private-helper removal across 43 further engine archives | 3,256 |
| Compiler-verified removal of unused C declarations in 13 E2fsprogs engines | 16,616 |
| Compiler-verified removal of unused C declarations in IPRoute2 `ip`, `tc` and ncurses | 15,319 |
| Compiler-verified removal of unused C declarations across 12 more archives | 22,617 |
| Compiler-verified removal of unused C declarations in 61 additional archives | 22,736 |
| Fixed-array directory hashing in 13 E2fsprogs engines | 130 |
| Fixed-array Hangul decomposition in 13 E2fsprogs engines | 130 |
| Checked Unicode trie traversal in the same 13 engines | 65 |
| Immutable IPRoute2 address-protocol names across 18 engines | 5,166 |
| IPRoute2 route-scope and route-realm tables across 18 engines | 9,954 |
| IPRoute2 netlink protocol names across 18 engines | 5,670 |
| Packed curl manual and its readers | 11,413 |
| Shared glibc FILE layouts in 42 byte-identical archives | 10,260 |
| Compiler-checked C-string literals in 123 byte-identical archives | 178,288 |
| Borrowed GNU tar timestamp array | 7 |
| GNU Bison constant literal lengths | 450 |
| Shared ncurses terminal layouts | 2,439 |
| IPRoute2 routing protocol readers across 18 engines | 4,806 |
| **Total** | **632,658** |

E2fsprogs accounts for 189,134 remaining occurrences, down from 401,012.
IPRoute2 accounts for 116,880, down from 265,323. GNU Inetutils accounts
for 55,033, down from 104,385. The curl crate accounts for 70,883, down
from 96,855. GNU gzip accounts for 1,656, down from 4,086, and XZ Utils
accounts for 9,412, down from 22,239.
The checksum replacement saved 135,168 stripped bytes. Removing unused source
preserved the entire ELF and link map byte-for-byte in those cleanup releases.
Sharing the live bitmap counter kept the stripped size at 25,081,136 bytes.
The directory-hash conversion also kept the stripped size at 25,081,136 bytes
and added 72 unstripped bytes. The Hangul and trie conversions together
added 11,264 stripped bytes. The IPRoute2 address-protocol conversion added
6,144 stripped bytes and 6,184 unstripped bytes across the multicall. The
scope and realm tables added 9,408 stripped bytes and 4,720 unstripped bytes.
The netlink tables added 5,360 stripped bytes and 12,112 unstripped bytes.
Packing the curl manual saved 151,536 stripped bytes and 618,464 unstripped bytes.
The current unstripped SHA-256 is
`f154fa79b5642c2cb6d01ff139e7f3b3ac1b32248ccd9b6e086b3be2e6bd7ad2`.
The stripped SHA-256 is
`2d3048f05281966b62aba39f5ae1742df42b878dfb8b6ae285ad4d5800c51fc4`.

| Code | Where it runs | Remaining work |
|---|---|---|
| IPRoute2 nested FDB activity | Default multicall, verified against canonical `bridge` on 259 records and live kernel operations | The adapter still constructs a borrowed slice from the initialized receive buffer |
| IPRoute2 address-protocol names | Immutable lookup table in all 18 linked engine archives. The two public lookup functions are emitted in the `ip` namespace | The configuration loader uses a temporary pointer array and the public functions still take raw ABI arguments |
| IPRoute2 route scope and realm names | Shared Rust implementation across all 18 engines, including the separate `bridge` build | The loader and four public C interfaces still exchange raw pointers |
| IPRoute2 netlink protocol names | Shared table in all 18 linked engines, including the public `ss` command | Loader and public C entry points still have raw ABI arguments |
| curl built-in manual | Immutable packed bytes shared by full manual and option help | Each output or help callback still receives a C string at the ABI boundary |
| IPRoute2 generic `parse_rtattr_flags` | Disposable `bridge` build | Audit the remaining callers before wider use |
| E2fsprogs bitmap population count | Shared by the filesystem checker and resizer | Move the bitmap buffer owners to safe Rust to remove the remaining raw ABI argument |
| E2fsprogs CRC16, CRC32C and big-endian CRC32 | One linked provider for each function, shared across 13 engines | Replace the raw buffers at the caller boundary as their owners are migrated |
| E2fsprogs error names | Three checked archives replace 54 static pointer slots with bounded byte offsets for 18 names | The public C interface still returns a pointer and reuses its fallback buffer for unknown values |
| E2fsprogs directory-hash TEA and half-MD4 transforms | Fixed-array borrows in all 13 linked engines | The outer directory-hash function still accepts C ABI buffers |
| E2fsprogs Hangul decomposition and Unicode trie lookup | Default multicall across 13 engines | The legacy cursor still reads caller-provided filename bytes and writes to its own scratch buffer through raw pointers |

The default GNU gzip 1.14 archive shares glibc's `FILE` layout. One
Rust module supplies the original `#[repr(C)]` struct and its three opaque
pointees to 26 other modules. This removes 468 duplicate raw-pointer field
declarations. The 18 pointer fields in the shared layout still describe the
glibc ABI. The complete static archive and the standalone executable each
matched their respective controls byte for byte. The Linux C and Rust probes
agreed on the struct's 216-byte size, 8-byte alignment, and all 29 field
offsets and widths. All 108 GNU gzip command cases and two Memcheck runs
passed. [Gzip pilot evidence](evidence/gzip-stdio-layout-pilot.json)

The default build selects 42 byte-identical archives. The source reduction
by package is bc-1.08.2 (342), coreutils-9.12 (792), diffutils-3.12 (630), gzip-1.14 (468), inetutils-2.8 (5,382), lz4-1.11.1 (90), patch-2.8 (432), pkgconf-3.0.11 (612), util-linux-2.42.4 (972), xz-5.8.4 (306), zstd-1.5.7 (234). The ELF and link map reproduced the packed-curl
release byte for byte, and the dispatcher and all 14,022 batch cases passed
again. [Release evidence](evidence/rustbox-shared-stdio-replays.json)

Sharing the layout changed 570 compiler inputs. When counting every compiled
copy, the total fell by 10,260. When counting each distinct source file once,
the total rose from 683,429 to 683,588. Copies of 46 formerly identical files
now have different contents across crates. This introduced 378 distinct files
and retired 300. All of those changes compiled to the same executable bytes.
Run `scripts/compare_pointer_source_variants.py PARENT_LINK SELECTED_LINK`
to reproduce both counts from the compiler inputs.
[Distinct source comparison](evidence/shared-stdio-distinct-source-counts.json)

To find identical layouts within other linked crates and reproduce the gzip
comparison, run the following locally. The ranker counts one retained
provider per archive. The pilot checks the compiler input set on both builds.

```sh
link=work/analysis/rustbox-multicall-link.json
python3 -B scripts/rank_stdio_layouts.py "$link"
python3 -B scripts/build_shared_stdio_pilot.py --link "$link" --output work/analysis/gzip-stdio-test
python3 -B scripts/test_gzip_stdio_pilot.py work/analysis/gzip-stdio-test "$link"
```

On the tested netlink release, 93 archives contained duplicate `FILE`
definitions matching the full layout, its three opaque pointees and all
three field type aliases. Retaining one provider per crate gives 39,618
candidate field declarations. To qualify a group, save the ranker's JSON
and supply package names from that report. The first batch cold-built 13
GNU Coreutils and 13 util-linux archives. Eight Coreutils archives preserved
all bytes after removing 792 repeated fields. Six util-linux archives
preserved all bytes after removing 972. The other 12 produced different
archive bytes and are deferred. [Batch evidence](evidence/coreutils-util-linux-stdio-pilots.json)

```sh
python3 -B scripts/rank_stdio_layouts.py "$link" > work/analysis/stdio-ranks.json
python3 -B scripts/build_shared_stdio_batch.py "$link" work/analysis/stdio-ranks.json \
  work/analysis/stdio-batch --package coreutils-9.12 --package util-linux-2.42.4
```

To select byte-identical builds in a multicall release, enroll their pilot
directories against the actual parent link. Enrollment replays every selected
compiler source, installs the cold-built archives and records the receipts.
For a whole-crate candidate with changed archive bytes,
`scripts/recover_shared_stdio.py LINK WHOLE_PILOT NEW_RESULTS --limit 8`
tries smaller groups. Each trial cold-builds the union of the proposed group
and every previously accepted module. The results file identifies the exact
pilot directory that can be enrolled and lists the remaining modules.
In a separate 43-archive sweep, 27 cold builds reproduced their complete
static archives after sharing `FILE` layouts. Those compiler inputs contain
8,028 fewer repeated raw-pointer fields. The other 16 rebuilt archives
differed from their controls and remain outside this selection.
[Archive comparisons and per-module counts](evidence/stdio-package-archive-comparisons.json)

The default build uses the checked-in stdio manifest. The explicit build below
selects a manifest on top of the packed curl manual.
Compare the resulting link report with the saved parent to verify the ELF,
link map, archive inputs and source counts.

```sh
python3 -B scripts/prepare_shared_stdio.py enroll PARENT_LINK work/analysis/stdio-selection.json PILOT_DIR...
scripts/build_rustbox_multicall.sh --shared-stdio work/analysis/stdio-selection.json
python3 -B scripts/audit_linked_pointers.py "$link" --verify-shared-stdio-from PARENT_LINK
```

`scripts/verify_shared_stdio_release.py PARENT_LINK SAVED_ELF PARENT_REPLAYS NEW_DIRECTORY`
checks that the entire binary, link map and every archive input match the
parent, then reruns the dispatcher and batch differential tests on the saved
ELF. It records the parent package-suite results with their hashes and
regenerates the source inventory and rankings for the selected layouts.




The C-string pass recognizes the Rust expression that casts a NUL-terminated
byte literal to `*const u8` and then to `*const c_char`. It parses both
literal spellings and checks their full byte sequences, including the
terminator, before generating `c"...".as_ptr()`. It skips embedded NULs,
macro token bodies and other pointer types. The netlink release had 133,397
matching expressions across 127 archives, or 118,690 in distinct source
files. These are candidates for crates whose compiler supports C literals.
[Candidate inventory](evidence/rustbox-c-string-candidates.json)

A separate pass removes calls to libc `strlen` on byte literals with a single
trailing NUL. It counts decoded bytes, including non-UTF-8 data, and emits a
Rust `usize` constant. Both casts and the call disappear. The pass checks the
foreign declaration and skips modules with ambiguous bindings. On the
499-name packed-curl build it identified 301 calls in 25 archives, including
225 in GNU Bison. Counting identical source files once gives 283 calls.
These are candidate counts. The release inventory records accepted builds.
[Literal length candidates](evidence/rustbox-literal-length-candidates.json)

A scan of the packed-curl build found 185 distinct C struct layouts with
repeated definitions inside individual archives. Their additional copies
account for 17,237 explicit pointer fields. On x86-64 Linux the largest
group is the System V variadic argument tag. Keeping one definition per
archive would remove 6,300 repeated fields across 98 archives. The scan
checks scalar alias targets and counts each archive separately. A cold
build and ABI checks are still required before sharing a definition.
Run `python3 -B scripts/rank_leaf_c_layouts.py LINK --limit 30` to reproduce
the ranking.
[Ranked layouts and per-archive counts](evidence/rustbox-leaf-c-layout-candidates.json)

Use `scripts/build_leaf_layout_pilot.py --link LINK --ranking RANKING --archive ARCHIVE --layouts NAME ... --output PILOT` to test several repeated layouts in one Cargo archive. Add `--replay` to verify the saved result independently. The replay parses each struct with Syn, resolves its field types in its own module, checks the exact source ranges, and reconstructs the compiler-input hashes. Compare the complete candidate and control archive hashes before counting a byte-identical reduction. Run `python3 -B tests/leaf-layout-selection.py` to check alias and attribute handling.

On x86-64 Linux, GCC, Clang and Rust agreed on the sizes and alignments of five public curl 8.23.0 records and on the offsets and widths of all 40 fields. Clang's header parse also matched the Rust field names and order. The checks cover `curl_slist`, `curl_header`, `curl_blob`, `curl_tlssessioninfo`, and `curl_version_info_data`. [Canonical ABI measurements](evidence/curl-public-layout-abi.json)

Run `python3 -B scripts/batch_leaf_layouts.py LINK RANKING OUTPUT` for a resumable Cargo sweep. It builds the highest-ranked archives first, replays their source edits, and saves each result in `OUTPUT/results.json`. The total includes only archives that reproduce the control bytes. The report also lists archives built by direct rustc, ambiguous layouts, changed archives and failed checks. Use `--exclude-layout` or `--exclude-package` to leave groups under separate verification out of the run.

The routing-baseline Cargo batch examined 89 archives. Sharing identical C layouts removed 2,243 raw-pointer field occurrences across 51 byte-identical candidate archives. 38 archives produced different bytes and 0 had failed checks. [Archive-by-archive results](evidence/cargo-leaf-layouts-routing.json) Run the same command with `--direct` and a separate output directory for E2fsprogs and IPRoute2 engines built directly by rustc. Each direct archive must first reproduce its original bytes from the selected source files.

The routing-baseline direct-rustc batch examined 14 archives. Sharing identical C layouts removed 289 raw-pointer field occurrences across 9 byte-identical candidate archives. 5 archives produced different bytes and 0 had failed checks. [Archive-by-archive results](evidence/direct-leaf-layouts-routing.json) For a trial that changes archive bytes, `scripts/recover_leaf_layouts.py LINK RANKING WHOLE_TRIAL OUTPUT` tests smaller groups together. The recovery recounts the selected fields and verifies their providers, consumers and compiler input hashes against the original trial. Cached trials can be resumed with a higher `--limit`. Use `python3 -B scripts/recover_leaf_layout_batch.py LINK RANKING OUTPUT DIRECT_BATCH CARGO_BATCH` to run this search across completed batches. It records newly recovered fields separately from the original byte-identical archives, and preserves skipped single layouts and compiler failures in the report.

For the System V tag, the complete E2fsprogs `e4defrag` archive remained
byte-identical with 50 modules sharing one definition. Replaying all 58
compiler inputs measured 100 fewer repeated pointer fields. GNU grep shared
35 definitions (70 fields) but its archive changed, so it is excluded from
the byte-identical selection. Independent GCC and Clang probes at two
optimization levels compared 160 live variadic cursors, including copies
and arguments on the stack. The shared declaration still has two raw ABI
fields. To repeat the archive checks, run
`python3 -B scripts/build_va_list_layout_batch.py LINK OUT --package grep-3.12`.
[Variadic ABI measurements and both archive comparisons](evidence/x86-64-va-list-layout-pilots.json)

The full x86-64 System V variadic-layout sweep rebuilt all 98 eligible archives
against the 123-archive native-string release. Fifty-five rebuilt byte for byte.
Selecting those 55 in an optional build removes 2,158 duplicate raw-pointer
field declarations from the compiler inputs, bringing the source count from
755,004 to 752,846. The other 43 archives changed during compilation and
account for 4,142 further candidate declarations. The ABI still uses two
pointer fields per shared definition.

To reproduce the sweep, run `python3 -B scripts/build_va_list_layout_batch.py LINK OUT`
with the link report from `51c7a90`. To select the 55 identical results, pass
`--va-list-layouts batches/multicall-va-list-layouts.json` to
`scripts/build_rustbox_multicall.sh` with the same parent selections.
[98-archive results](evidence/x86-64-va-list-layout-batch.json) The ordinary Linux linker reproduced the complete 499-name executable and link map byte for byte with these 55 archives selected. [Linux link comparison](evidence/x86-64-va-list-layout-normal-link.json)

For an archive whose full variadic substitution changed the compiled bytes, run
`python3 -B scripts/recover_shared_stdio.py LINK WHOLE_PILOT OUT --kind va-list --limit 8`.
It tests groups of consumer modules against the original archive, retaining a
group only when it compiles byte for byte together with every previously
accepted module. The provider stays fixed. The final source replay checks the
selected modules and their hashes. `OUT/results.json` identifies the accepted
trial and lists the modules still outstanding.
To apply this search across a completed sweep, run
`python3 -B scripts/build_va_list_layout_batch.py LINK OUT --recover-from SWEEP --trials 4`.
The command processes changed archives in order of potential savings and reuses
completed trials on restart. Add `--package grep-3.12` to select one package.
Pass `--manifest PATH` to write an optional multicall selection after all the
requested archives finish and their accepted source hashes replay.

In E2fsprogs `tune2fs`, the first group shared the layout in 39 modules.
All 88 compiler inputs replayed, and the cold-built archive matched its
original SHA-256. The optional archive went from 16,459 raw-pointer type
occurrences to 16,381, a reduction of 78. [Compiler receipt](evidence/tune2fs-va-list-subset.json)

The next jointly verified groups cover 58 `tune2fs` modules (116 fields,
including those first 78) and eight GNU grep modules (16 fields). All
88 and 131 compiler inputs respectively replayed, and both archives
matched their controls byte for byte. To select those 132 reductions on
the native-string parent, pass
`--va-list-layouts batches/multicall-va-list-subsets.json`.
The completed 43-archive search qualified 1,398 repeated fields across 31 byte-identical archives, including the initial 132. [Expanded source selection](batches/multicall-va-list-subsets.json)

In ncurses, 132 modules shared the variadic layout and removed another 264
duplicate pointer fields. All 266 compiler inputs replayed, and the archive
SHA-256 matched. Combining this optional selection with the 55 full-archive
results and the initial grep and tune2fs selections brought the compiler-input
count from 755,004 to 752,450 across 58 affected archives. When identical
files are counted once, the count increased from 532,355 to 593,216 because
re-exports can give formerly identical files different source bytes. Both
counts measure declarations.
[Ncurses selection](batches/ncurses-va-list-subset.json) ·
[Combined source inventory](evidence/x86-64-va-list-58-source-selection.json)

On the packed LZ4 candidate, gzip reused its existing compiler receipt and IPRoute2 `arpd` reproduced its changed parent archive byte for byte in a cold build. Selecting both removes 78 repeated variadic pointer fields (58 in gzip and 20 in arpd), taking the compiler-input count from 747,291 to 747,213. Counting identical source files once gives 531,802, up from 528,914 because the edits distinguish compiler inputs that previously shared content. Run `scripts/refresh_pointer_selections.py LINK OLD_MANIFEST NEW_MANIFEST WORKSPACE --layer shared_va_list_layouts` to repeat the check on another release. [Archive receipts and combined counts](evidence/gzip-arpd-variadic-refresh.json)

To measure overlapping reductions together, run `python3 -B scripts/compose_pointer_selections.py LINK NEW_DIRECTORY --shared-va-list-layouts VA_MANIFEST --closed-inline-groups HELPERS_MANIFEST --shared-scalar-ffi FFI_MANIFEST`. Each stage replays compatible archives on the preceding stage’s compiler inputs and records the reason for every deferred archive. The resulting reports describe a candidate source selection for the same executable. The output directory appears after the complete recount passes.

To carry these selections to a later release, run
`python3 -B scripts/rebase_va_list_layouts.py LINK OUTPUT_MANIFEST INPUT_MANIFEST...`.
It checks archive bytes, replays the selected compiler sources, and lists any
archives that need a new build. On the default tar release at `582f6ba`, all 58
selections replayed. Selecting them would bring the count from 754,997 to
752,443. [Tar release source replay](evidence/tar-default-va-list-rebase.json)

The terminal layouts were also cold-built on top of the 132-module variadic selection. Across the same 266 ncurses inputs the two changes removed 2,703 duplicate pointer fields together, with the archive still byte-identical. [Combined ncurses build](evidence/ncurses-combined-layouts.json)

The util-linux `isosize` candidate reads ISO 9660 sector counts and block sizes from borrowed eight- and four-byte arrays. It removes eight raw-pointer types and fourteen pointer offsets. The archive matched both canonical compilers on 196 generated images, including disagreements between the two byte orders, truncated inputs and mixed-success file lists. Four Memcheck runs passed. [ISO numeric reader checks](evidence/util-linux-isosize-borrowed-numbers.json)

The complete 499-name candidate matched the same ISO profiles through both dispatch modes, passed 100 further util-linux command comparisons, and measured 24,961,776 bytes stripped. [Full executable results](evidence/util-linux-isosize-borrowed-numbers-multicall.json)

The optional release selector accepts verified variadic layouts after the
C-string substitutions. Starting with only the original `e4defrag` archive
in a fresh cache, the normal preparation step rebuilt the same bytes and
compiler receipt. The inventory replay checked 4,908 source inputs across
127 archives and attributed the 100-field change to `e4defrag`. Five
negative tests rejected altered hashes, a different provider, an incomplete
module list, and a missing C-string parent. Use
`scripts/prepare_va_list_layouts.py enroll LINK MANIFEST PILOT` with Python,
then pass `--va-list-layouts MANIFEST` before the parent build options.
[Clean rebuild and source receipt](evidence/e4defrag-va-list-preparation.json)

Ncurses 6.6 has separate narrow and wide numeric terminal layouts. Sharing
each declaration inside its own crate removes 2,439 repeated raw pointer
fields in a replay of all 266 compiler inputs. GCC and Clang each confirmed
the size, alignment and 13 field offsets of both layouts. They also checked
eight numeric reads each, including a wide value of 65,537. A cold rebuild
of all 266 inputs reproduced the complete original archive byte for byte.
The source replay confirmed both providers and all 139 changed modules.
The default release now selects both shared terminal layouts.
[Complete release verification](evidence/rustbox-ncurses-termtypes-replays.json)
[Ncurses source projections and C ABI measurements](evidence/ncurses-termtype-layout-sources.json)

The optional `--ncurses-termtypes MANIFEST` build selection can follow
other source changes. A combined source replay with the verified
`e4defrag` variadic layout removed 2,539 repeated fields across the two
packages. Every other measured pointer metric matched the parent. The
normal preparation step repeated the ncurses cold build from an empty
selection cache and reproduced the archive and its compiler receipt. The
ncurses verifier also rejected swapped narrow and wide layout hashes,
a wrong provider, missing modules, and changed archive and source hashes.
[Combined inventory and manifest digests](evidence/ncurses-e4defrag-layouts-combined.json)

The GNU Bison 3.8.2 pilot replaced 225 calls to `strlen` and 450 raw
pointer casts in eight modules. Rebuilding all 150 selected sources
produced a different archive. The resulting `bison` and `yacc` passed
13 comparisons against each of the GCC and Clang upstream builds,
including five generated parsers and a yacc parser compiled and exercised
for each oracle. Both frontends generated a parser under Memcheck with
zero reported errors. This result applies to the isolated Bison executable.
[Bison pilot and generated-file digests](evidence/bison-literal-length-pilot.json)

The default 499-name executable selects the checked Bison constant lengths.
[Complete release checks](evidence/rustbox-bison-length-replays.json)

Bison includes its invocation name in help and diagnostics. The comparison
passes `./bison` for the symlink invocation and `bison` for the multicall
subcommand, matching upstream's `argv[0]` in each case. It compares the
original output bytes, including the usage line.

The full 499-name Bison preview passed all 52 comparisons across both
dispatch modes and both canonical compilers, using embedded M4 and Bison
resources. Each combination compiled and ran five C/C++ parsers and a
yacc-generated parser. Rerunning the suite on the saved executable gave
the same results. An empty-cache rebuild reproduced the complete archive
and all 150 compiler-input digests. Use `--bison-literal-lengths` to select the
archive explicitly in the normal multicall build.
[Full Bison multicall comparison](evidence/bison-literal-length-multicall.json)

```sh
python3 -B tests/c-string-literals/lengths.py
python3 -B scripts/rank_c_string_literals.py --lengths "$link"
scripts/build_private_inline_tool.sh
python3 -B scripts/build_literal_lengths_pilot.py --link "$link" --archive "$archive" --output "$pilot"
python3 -B scripts/verify_c_string_sources.py --lengths "$link" "$pilot"
```

On the pinned April 2023 nightly, the same scan uses a crate-private macro
with a `const CStr::from_bytes_with_nul` result and the compiler's
`const_cstr_methods` feature. Each call validates its terminator during
compilation, including in ordinary runtime expressions. The regression
fixture covers non-UTF-8 bytes, missing terminators and embedded NULs.
Run `python3 -B tests/c-string-literals/legacy.py` to repeat it.

E2fsprogs `mklost+found` used this path for 13 literals and removed 26
explicit casts. Its complete static archive and executable each reproduced
their original bytes. Both canonical compilers agreed with the candidate on
all seven command and filesystem cases. Creation and an existing-file error
also passed Memcheck.
[E2fsprogs pilot evidence](evidence/e2fsprogs-mklost-found-c-strings.json)

In a separate GNU gzip pilot, 240 literals across 15 modules removed 480
explicit raw-pointer type occurrences and added 240 pointer extractions
at existing C interfaces. The Rust compiler now checks each string's
termination. Both the full archive and the standalone gzip executable matched
their controls byte for byte. All 108 GNU gzip command cases and both
Memcheck runs passed. [Gzip comparison](evidence/gzip-c-string-pilot.json)

Applied in sequence, the shared stdio and C-string changes remove 948
explicit raw-pointer type occurrences from gzip. The combined build
reproduced the original archive and executable. The 108 GNU gzip command
cases and two Memcheck runs also passed on that executable.
[Combined compiler and test evidence](evidence/gzip-composed-stdio-c-strings.json)

Flex 2.6.4 qualified 5,271 literals across 18 modules, including the
built-in scanner skeleton. This removes 10,542 explicit raw-pointer type
occurrences and adds 5,271 typed pointer extractions at C interfaces. Both
the complete archive and the standalone Flex executable reproduced their
original bytes. Fourteen canonical comparisons passed, including ten
generated scanner builds and executions. All three frontend comparisons
and four Memcheck runs passed. [Flex comparison](evidence/flex-c-string-pilot.json)

```sh
python3 -B tests/c-string-literals/check.py
scripts/build_private_inline_tool.sh
python3 -B scripts/rank_c_string_literals.py "$link"
python3 -B scripts/build_c_string_literal_pilot.py --link "$link" --archive GZIP_ARCHIVE --output NEW_DIRECTORY
python3 -B scripts/test_gzip_stdio_pilot.py NEW_DIRECTORY "$link"
```

For a group of packages, save the JSON from `rank_c_string_literals.py`
and run `scripts/build_c_string_batch.py LINK RANKS NEW_DIRECTORY --package PACKAGE`.
The batch compares the complete archive for each package and records changed
builds separately. To replay an individual pilot's complete source receipt,
run `scripts/verify_c_string_sources.py LINK PILOT_DIRECTORY`.

The first five-package batch reproduced the complete ACL, Flex and gzip
archives after 5,741 literal conversions, removing 11,482 explicit casts.
The complete Bison and tar archives differed and are deferred for separate
verification. [Five-package compiler results](evidence/native-c-string-first-batch.json)

For IPRoute2 the builder starts from the selected netlink archive and
replays the earlier address, scope and realm changes before it converts
strings. In `arpd`, 397 native C strings removed 794 explicit casts while
preserving every archive byte. The independent inventory also reconstructed
the inputs from the checked-in manifests.
[IPRoute2 arpd compiler evidence](evidence/iproute2-arpd-c-string-pilot.json)

The same batch command handles engines that invoke `rustc` directly. It
replays their compiler arguments, dependency archives and source path
remapping, then checks every Rust input to each compilation. IPRoute2
`bridge` reproduced its selected archive after converting 1,309 literals
and removing 2,618 explicit casts. E2fsprogs `badblocks` rebuilt successfully
with 215 checked literals, but its archive bytes changed. It remains outside
the byte-identical selection.
[Direct compiler results](evidence/direct-rustc-c-string-pilots.json)

All 24 GNU Coreutils archives were cold-built with the previously verified
stdio changes applied wherever eligible. Twenty-one reproduced their
original bytes after 10,317 literal conversions, removing 20,634 explicit
casts. Groups 07, 08 and 20 changed archive bytes and remain deferred.
These source counts enter the production inventory only after the complete
link and public multicall checks.
[GNU Coreutils archive results](evidence/coreutils-native-c-strings.json)

All 14 util-linux 2.42.4 archive groups also completed both cold builds.
Groups 01 through 12 reproduced the original archives byte for byte after
11,128 literal conversions, removing 22,256 explicit casts. Groups 13 and
14 changed archive bytes. Across Coreutils and util-linux, 33 of 38 whole
archives qualified, accounting for 42,890 cast occurrences before release
integration. [util-linux archive results](evidence/util-linux-native-c-strings.json)

For a differing Coreutils or util-linux archive, inspect the applet entry
sections with `objdump`. The recovery script uses the changed entries to
choose modules for a second cold build and replays the source modifications.
Only an exact match of the entire archive qualifies the resulting subset.
For Coreutils group 07, retaining the original `ln` module recovered
1,412 literal conversions in 12 other modules, or 2,824 explicit casts.
[Coreutils group 07 recovery](evidence/coreutils-07-literal-recovery.json)

The same check recovered 1,799 literals in 14 Coreutils group 08 modules
with `date` excluded and 1,902 in nine util-linux group 13 modules with
`unshare` excluded. Both complete archives reproduced their original bytes.
Together the first three subset builds recovered another 10,226 casts.
[Coreutils group 08](evidence/coreutils-08-literal-recovery.json) ·
[util-linux group 13](evidence/util-linux-13-literal-recovery.json)

In util-linux group 14 the changed entry sections belonged to `cfdisk` and
`fdisk`. The remaining eight modules recovered 2,528 compiler-checked
strings and 5,056 casts in a byte-identical archive. The 33 whole archives
and four recovered subsets now cover 29,086 literal conversions and **58,172
explicit casts** across Coreutils and util-linux. Six modules remain in
this batch, including the standalone Coreutils `printf` group.
[util-linux group 14](evidence/util-linux-14-literal-recovery.json)

```sh
python3 -B scripts/recover_applet_literal_modules.py "$link" "$whole_pilot" "$subset_pilot"
python3 -B tests/c-string-literals/release.py "$link" "$subset_pilot/pilot.json"
```

All 18 IPRoute2 engines reproduced their full static archives after 26,787
literal conversions removed 53,574 explicit casts. This included the
separate direct-rustc build for `bridge`. Each replacement retains one
pointer extraction at the C interface. An independent source replay against
the packed-curl parent checked all 18 compiler-input digests and archives.
[IPRoute2 per-engine receipts](evidence/iproute2-native-c-string-archives.json)

Eight E2fsprogs archives reproduced every byte after 752 checked C-string
conversions removed 1,504 explicit casts. Source replay verified all eight
against the packed-curl parent. The remaining twelve E2fsprogs archives
and the Procps-ng and Shadow archives changed bytes and remain outside
this selection. Each converted literal still crosses the C interface
through one pointer extraction.
[Complete 22-archive comparison](evidence/e2fsprogs-procps-shadow-native-c-strings.json)

In `badblocks`, converting all 215 literals changed the archive. Splitting
them into 112 literals from shared library code and 103 from the utility
also changed each archive. Testing smaller groups recovered eight modules
with 51 literals. Those 102 explicit casts can be removed while retaining
the original archive bytes. All 60 compiler inputs were replayed against
the packed-curl build. Five subset comparisons expanded that group to 14 modules and 92 literals.
The jointly rebuilt archive reproduced the original bytes, removing a total
of 184 casts and leaving 92 C-interface pointer extractions.
`recover_e2fsprogs_literal_modules.py` can use a verified peer as its seed,
then check the complete target archive independently.
[Badblocks selections and archive hashes](evidence/e2fsprogs-badblocks-literal-subsets.json)

The same eight modules also passed in `mke2fs`. The full 1,394-literal
conversion had changed its archive. The smaller selection reproduced the
original archive and removed 102 explicit casts across its 97 compiler
inputs. The batch script tests each remaining engine against its own
archive and records matching and differing builds separately.
[Verified mke2fs subset](evidence/e2fsprogs-mke2fs-literal-subset.json)

Applying the 14-module `badblocks` selection to the 11 other differing
E2fsprogs engines reproduced the entire archive in 4 cases (`dumpe2fs`, `fuse2fs`, `mke2fs`, `tune2fs`).
Those matching builds remove 736 explicit casts across their compiler inputs.
The other 7 archives changed bytes and are recorded individually.
Each engine contributes at most one independently verified selection to
the release tally.
[Per-engine source and archive hashes](evidence/e2fsprogs-seeded-c-string-archives.json)

In a separate `mke2fs` build, selecting individual static-array literals
covered 319 strings across 11 modules, including the generated error
tables and filesystem feature names. Replaying all 97 compiler inputs
reproduced the complete archive with 638 fewer explicit casts. The
51-literal selection overlaps this one in the extended-attribute module.
[Mixed-array archive and overlap](evidence/e2fsprogs-mke2fs-mixed-array-c-strings.json)

The same static-array selection was cold-built for four E2fsprogs engines.
Counts are per archive. The best complete selection for each engine counts once.

| Engine | Literals selected | Compiler inputs | Explicit casts removed in byte-identical builds |
| --- | ---: | ---: | ---: |
| `badblocks` | 8 | 60 | 16 |
| `mke2fs` | 319 | 97 | 638 |
| `debugfs` | 509 | 125 | 1,018 |
| `e2fsck` | 884 | 115 | 1,768 |

[Complete archive hashes and selected modules](evidence/e2fsprogs-four-static-array-archives.json)

GNU Gawk 5.4.0 reproduced its complete archive after converting 5,005 C
literals in 28 modules. Independent replay checked all 39 compiler inputs,
including the 11 untouched modules. This removes 10,010 explicit casts and
retains 5,005 pointer extractions for the C interface. The verified archive
is eligible for the next C-string selection.
[Gawk archive and source digests](evidence/gawk-native-c-strings.json)

The broader C-string sweep cold-built 44 archives.
Of those, 31 reproduced every archive byte and passed a separate replay
of their compiler inputs. They cover 17,407 literals and 34,814
removable casts, including the Gawk result above. The 13 changed archives
remain eligible for smaller, separately compiled selections.
[Per-archive C-string results](evidence/remaining-utility-native-c-strings.json)

For archives that changed bytes, `recover_literal_array_modules.py` can
select modules where every eligible cast falls inside a top-level static or
constant array. It matches parsed Rust byte ranges against the existing
C-string edits. In curl, 906 literals in three modules meet this condition.
A further 680 array literals occur in modules with other casts. Passing
`--output DIRECTORY` cold-builds the selected subset and checks its full
archive and compiler sources.
[Selection counts for five packages](evidence/static-array-c-string-selection.json)

The static-array-only retry examined 13 differing archives for the Cargo-built utilities.
It reproduced 12 entire archives with 10,912 fewer explicit casts
across those builds. The comparison records 1 different archives
and 0 engines with no proper subset. Counts overlap earlier
per-engine trials and are credited once per selected archive.
[Per-engine outcomes and hashes](evidence/mixed-array-c-string-utilities.json)

The static-array-only retry examined 14 differing archives for the legacy compiler engines.
It reproduced 14 entire archives with 7,662 fewer explicit casts
across those builds. The comparison records 0 different archives
and 0 engines with no proper subset. Counts overlap earlier
per-engine trials and are credited once per selected archive.
[Per-engine outcomes and hashes](evidence/mixed-array-c-string-legacy.json)

Pass `--include-mixed` to select individual literals inside those arrays
when a module also contains casts in functions or other declarations.
`scripts/recover_static_array_batch.py LINK WHOLE_BATCH OUTPUT` applies
the same rule to each differing archive. It records source and archive
hashes and counts a reduction only after the complete archive matches.
Use the same command with `--check REPORT` and the original package filters
to recompute the outcomes from the saved archives and compiler inputs. The replay scans every
compiler input for eligible literals and rejects a whole-archive receipt
that omits an eligible module.
For Diffutils, File and Findutils the replay verified 482, 464 and 530
removed casts respectively. All three archives matched their release
parents byte for byte. These counts describe candidate builds.
[Three-archive replay](evidence/static-array-replay-three-utilities.json) ·
[Missing and altered receipt tests](tests/c-string-literals/array-batch-replay.py)

All 13 utilities archive outcomes were independently reconstructed from their compiler-selected sources and existing archive bytes. Run the read-only batch check against the saved report to repeat the comparison. [Utilities replay inputs](evidence/mixed-array-c-string-utilities.json)

All 14 legacy archive outcomes were independently reconstructed from their compiler-selected sources and existing archive bytes. Run the read-only batch check against the saved report to repeat the comparison. [Legacy replay inputs](evidence/mixed-array-c-string-legacy.json)

For a static-array candidate that still changes archive bytes,
`scripts/refine_static_array_selection.py LINK CANDIDATE OUTPUT` tests
smaller sets of modules. Each newly accepted set is rebuilt together and
checked against the original archive and compiler inputs. The Inetutils
`ifconfig` trial examined 6 combinations after the original four-module
selection changed the archive. It verified 0 removed casts.
[ifconfig refinement outcomes](evidence/ifconfig-array-refinement.json)

In E2fsprogs `badblocks`, the older Rust compiler reproduced all archive
bytes after changing eight literals in the extended-attribute module.
The source replay checked 60 inputs. These 16 removed casts are already
covered by the earlier 184-cast result.
[Mixed-module build and source digests](evidence/e2fsprogs-mixed-array-c-strings.json)

The same array-only conversion reproduced 12 complete E2fsprogs archives.
An independent scan of every compiler input verified 3,461 replaced literals
and 6,922 removed casts across the 12 engines. The counts include the
earlier individual trials. Each archive still has its own source digest.
[Per-engine counts and hashes](evidence/e2fsprogs-twelve-static-array-replay.json)

The Less message-catalog baseline checks all 331 built-in messages against
the canonical definitions. It reloads every override, checks that earlier
pointers still return their original strings, and exercises a help buffer
with an embedded NUL. Both canonical compilers and the linked Rust archive
returned identical output. The Rust archive also passed Memcheck.
[Less API baseline](evidence/less-message-catalog-baseline.json)

The candidate packs the 331 default texts and 332 symbolic names into
immutable byte tables. Overrides retain their original C allocation
addresses across reloads. After 847 native C strings were selected in the
Less archive, this separate conversion removed another 333 explicit pointer
types and 662 pointer extractions. The cold build reproduced its control,
and all 40 compiler inputs were replayed. Both canonical compilers
passed 22 command comparisons. The API checks cover invalid IDs,
unknown names and retained strings under Memcheck.
[Catalog archive and comparisons](evidence/less-checked-message-catalog.json)

The saved 499-name candidate passed 88 public comparisons for
Less and lessecho. The custom help tests exercised raw bytes, newlines,
repeated overrides and embedded NULs through both dispatch modes and
both canonical compilers. The stripped candidate is 24,938,640 bytes.
[Multicall comparison](evidence/less-checked-catalog-multicall.json)

The same 499-name executable also passed the zstd, less, curl suites with those checked archives linked together. Relative to the reproduced production parent it measured 24,934,528 bytes stripped (a signed reduction of 27,248 bytes). [Combined executable results](evidence/checked-triple-multicall.json)

The same 499-name executable also passed the zstd, less suites with those checked archives linked together. Relative to the reproduced production parent it measured 24,934,528 bytes stripped (a signed reduction of 27,248 bytes). [Combined executable results](evidence/checked-pair-multicall.json)

The compiler-source audit follows each archive through preparation and the
live rewrite. It verifies the before and after source hashes, the complete
archive digest, and the pointer counts on the actual compiled Rust. Against
the packed-manual release, the three candidate archives together account for
6,265 fewer explicit raw-pointer type occurrences.

| Archive | Release source | After byte-identical changes | After live rewrite |
|---|---:|---:|---:|
| curl | 74,055 | 70,883 | 70,853 |
| Less | 8,441 | 6,747 | 6,414 |
| Zstd | 24,547 | 23,575 | 23,511 |

The audit also counts raw borrows, pointer extractions and slices created
at raw C boundaries. Run `scripts/count_checked_parser_changes.py` with
the package, original link, prepared link and cold-build directory.
The curl candidate still uses 1,828 pointer extractions at compiled call sites,
including the 1,586 native string literals passed across C interfaces.
[Curl source inventory](evidence/curl-compiled-pointer-counts.json) ·
[Less and Zstd source inventories](evidence/zstd-less-compiled-pointer-counts.json)

The Linux errno candidate replaces integer reads and stores through
`__errno_location()` with a shared pair of Rust functions. The functions
access glibc's thread-local cell at each operation. Modules qualify only
when the syntax checker accounts for the private declaration and every
use. Address-taking and compound assignments leave a module ineligible.

| Compiler-selected sources | Eligible modules | Integer reads | Integer writes | Net pointer declarations removed |
|---|---:|---:|---:|---:|
| GNU gzip | 8 | 4 | 8 | 7 |
| GNU grep | 14 | 11 | 21 | 13 |
| GNU sed | 13 | 5 | 53 | 12 |

These are source projections. The accessor itself matched glibc for signed
integer endpoints, failed file operations and signal-handler save/restore in
four concurrent threads. GCC and Clang each exercised the canonical and Rust
accessors, then repeated the runs under Memcheck.
[Source projections and thread checks](evidence/errno-value-access-source.json)

The GNU grep candidate changed the archive bytes after replay of all 131 compiler inputs.
It replaced 11 direct errno reads and 21 stores in 14 modules.
Both canonical compilers matched all 36 public command cases,
and the linked API tests agreed across all four builds with four Memcheck runs.
[GNU grep archive and comparisons](evidence/grep-errno-archive.json)

The GNU gzip candidate changed the archive bytes after replay of all 66 compiler inputs.
It replaced 4 direct errno reads and 8 stores in 8 modules.
Both canonical compilers matched all 14 public command cases,
and the linked API tests agreed across all four builds with four Memcheck runs.
[GNU gzip archive and comparisons](evidence/gzip-errno-archive.json)

The GNU sed candidate changed the archive bytes after replay of all 87 compiler inputs.
It replaced 5 direct errno reads and 53 stores in 13 modules.
Both canonical compilers matched all 30 public command cases,
and the linked API tests agreed across all four builds with four Memcheck runs.
[GNU sed archive and comparisons](evidence/sed-errno-archive.json)

Across all 127 linked archives at the packed-manual release, the syntax scan
found 942 value reads and 860 stores in 477 eligible modules across 78
archives. One retained glibc declaration per eligible archive would remove
399 duplicate pointer declarations. The four largest groups by access count
are Shadow, Findutils, GNU tar and Gawk. Their individual compiler-source
replays matched the batch scanner, as did GNU sed, grep and gzip.
These are candidate counts. Rebuild and runtime results are recorded separately.
[Per-archive errno candidates](evidence/errno-value-access-candidates.json)

The Shadow archive applies the accessor after 107 verified native C strings.
It replaces 187 direct reads and 224 writes in 49 modules.
Both canonical compilers matched 79 public cases each.
Two error paths also matched across the canonical builds and candidate in six Memcheck runs.
[Shadow archive evidence](evidence/shadow-errno-archive.json)

The GNU Findutils archive applies the accessor after 265 verified native C strings.
It replaces 27 direct reads and 90 writes in 27 modules.
Both canonical compilers matched 38 public cases each.
Two error paths also matched across the canonical builds and candidate in six Memcheck runs.
[GNU Findutils archive evidence](evidence/findutils-errno-archive.json)

To reproduce the source selection and Linux command checks for one archive,
run the following from the repository with the saved link report and package
oracle volume. The optional `--build` cold-builds a missing candidate.
The command also verifies the archive digest when reusing an existing build.

```sh
python3 -B scripts/check_errno_archive.py sed \
  work/analysis/curl-manual-final/release.json work/analysis/sed-errno-pilot --build
```

For Shadow and Findutils, pass the saved link report for the native C string
selection used to build that archive. The Shadow baseline covers 32 programs
in 79 cases per canonical compiler, including eight account database cases.
Findutils covers 38 per compiler. Its archive tests run the canonical
`updatedb` shell with the selected `find` and `frcode` engines.
[Canonical command baselines](evidence/errno-ranked-command-baselines.json)

Shadow and Findutils also passed together in a full 499-name executable.
Each dispatch mode matched both canonical compilers for all 79 Shadow and
38 Findutils cases, for 468 comparisons. The in-binary `updatedb` produced
the same database bytes. The stripped candidate measured 24,961,776 bytes.
[Combined executable evidence](evidence/shadow-findutils-errno-multicall.json)

The source replay also composes these passes across GNU awk, grep, gzip,
sed, Findutils and Shadow. All six replayed from the shared-stdio release
through their verified native string selections. Across their compiled
sources, the errno conversion would replace 310 reads and 414 writes and
remove 124 raw-pointer declarations. Those counts include the package
results above. Reproduce the selection and pass its output link to the
archive checker for the supported package.

```sh
python3 -B scripts/prepare_errno_parents.py work/analysis/shared-stdio-final/release.json \
  work/analysis/composed-errno-parent.json grep gzip sed gawk shadow findutils
```

[Per-package compiler input hashes and counts](evidence/errno-composed-source-counts.json)

All six checked errno archives also linked into one 499-name executable.
This candidate used the native-string inputs for GNU awk, grep, gzip, sed,
Findutils and Shadow. Its command and locale results matched their independent
checks in both dispatch modes. It measured 24,961,776 bytes stripped.
[Six-archive multicall comparison](evidence/six-composed-errno-multicall.json)

Across all 713 compiler inputs for those six rebuilt archives, the packed-curl
release contained 82,241 explicit raw-pointer type occurrences. The prepared
inputs contained 70,493 after verified stdio and native-string changes.
The errno conversion brought that count to 70,369 and replaced 310 direct
reads and 414 writes through the glibc pointer. The total reduction across
all layers is 11,872. GNU awk alone fell from 28,578 to 18,550. The audit
also records pointer extractions and raw borrows for every package.
[Six compiled source inventories](evidence/six-errno-compiled-pointer-counts.json)

GNU grep, gzip and sed also passed after cold-building the errno and
native string changes in order. Each build reproduced its original archive
before conversion. All three matched the earlier public command and
Memcheck results on the newly selected compiler inputs.
[Archive comparisons](evidence/grep-gzip-sed-composed-errno-archives.json)

The complete GNU awk archive replaced 76 errno reads and 18 writes after
5,005 native string substitutions. Both canonical compilers matched 26
public command cases and 17 additional field-width, numeric conversion and
I/O profiles. The two canonical binaries, original archive and candidate
each passed three of those profiles under Memcheck.
[Archive comparisons](evidence/gawk-errno-archive.json)

The GNU awk baseline exercises `FIELDWIDTHS` at and above the 64-bit
unsigned limit, MPFR parsing in decimal and non-decimal modes, and errors
for a missing script with a non-UTF-8 filename. Seventeen profiles matched
between both canonical compilers and the original Rust archive. Each ran
the overflow, non-decimal numeric and I/O cases under Memcheck.
[GNU awk baseline](evidence/gawk-errno-baseline.json)

The byte-classification pilot checks a value-only alternative to indexing
glibc's `__ctype_b_loc()` table. On this target an optimized `isdigit` call
returned 1 for ASCII `0`, while the table returned the mask 2,048.
The Rust helper explicitly reconstructs each glibc mask after classification.
GCC and Clang each checked every byte against all 12 masks in 20 locales
(61,440 comparisons per run), including ISO-8859-1 and EUC-JP.
Every result and caller errno matched, including under Memcheck. These checks
cover the helper before it is selected in an applet.
[Classification and locale results](evidence/glibc-ctype-values.json)

The helper also matched glibc while four threads independently switched
locales. Each thread checked all 256 bytes and 12 masks over 32 rounds,
with a distinct errno sentinel in every thread and round. GCC and Clang
each passed 393,216 comparisons and repeated them under Memcheck.
[Thread-local locale results](evidence/glibc-ctype-thread-local.json)

Pkgconf's argument splitter and package-file parser contain nine calls to
the canonical unsigned-byte classifiers. The matching Rust expressions
read the glibc table directly. A replay through the shared stdio layout and
1,202 native strings preserves the C call order and removes four explicit
pointer types from those two modules. Generate the parent with
`scripts/build_pkgconf_ctype.py --prepare-parent LINK`, then run the same
script with `--link PREPARED_LINK --replay` to check all compiler inputs.
[Pkgconf compiler sources](evidence/pkgconf-ctype-parser-sources.json)

The rebuilt pkgconf archive matched both canonical compilers in
55 command comparisons each. Each full API run covered 51,200
argument splits and 5,120 package files across 20 locales. The comparison
checks raw and decoded arguments, error returns, callback keys and values,
and warnings. Eight Memcheck runs passed across the canonical builds,
original and candidate. [Pkgconf archive results](evidence/pkgconf-ctype-parser-archive.json)

All five pkgconf commands passed 220 comparisons in the complete 499-name
candidate through symlink and subcommand dispatch. Across all 14 upstream
fixture suites, the control and candidate each passed 430 cases per dispatch
mode. The upstream runner skipped four Windows sysroot cases on Linux.
The stripped candidate measured 24,961,776 bytes.
[Pkgconf multicall and fixture results](evidence/pkgconf-ctype-multicall.json)

An inventory of the shared-stdio release found 527 table-read expressions
with an explicit unsigned-byte index in 131 modules across 44 archives.
All uses matched the narrow spelling in 67 modules. The first selected
site is GNU awk's integer array-key classifier. Its exact compiled source
matches the canonical unsigned-byte `isdigit` check. After the errno pass,
the candidate replaces one table read and drops its two pointer types.
Run `scripts/rank_ctype_bytes.py LINK` for the inventory or
`scripts/build_gawk_ctype.py --link LINK --replay` for the reviewed substitution.
[Inventory](evidence/glibc-ctype-byte-candidates.json) ·
[GNU awk compiler-source replay](evidence/gawk-ctype-key-source.json)

The cold-built GNU awk archive passed the same 26 public commands and
17 errno profiles as its predecessor. For array keys, GCC, Clang, the
original and the candidate each received the same 2,140-record byte stream
in all 40 locale and byte-mode combinations. Keys included every possible initial byte,
integer bounds, spellings such as `01` and repeated insertions. Outputs matched
the previous errno-only archive. Eight additional Memcheck runs passed.
[Compiled GNU awk array-key results](evidence/gawk-ctype-key-archive.json)

The full 499-name core also passed 104 GNU awk command comparisons,
the `awk` alias checks and all 40 raw-key locale profiles through both
dispatch forms. The control reproduced the full release, and the candidate
measured 24,961,776 bytes stripped.
[Full GNU awk multicall results](evidence/gawk-ctype-multicall.json)

The predecessor and both canonical compilers also agree on array-key
identity for a corpus of 2,140 input records per invocation. It contains
every leading byte, repeated keys, signed numbers and integer bounds.
All byte-mode runs read 2,140 records. In EUC-JP and GB18030 locale
mode, all four implementations read the invalid multibyte stream as one
record and produced identical warnings and output. Eight Memcheck runs passed.
[GNU awk array-key baseline](evidence/gawk-integer-key-baseline.json)

Both dispatch modes of the original full executable also reproduced these
40 locale profiles and the `awk` alias checks. The standalone command suite
added 104 comparisons against the two canonical compilers. In subcommand
mode, Memcheck ran the multicall executable directly with `gawk` as its
first argument. [Release executable baseline](evidence/gawk-array-key-multicall-baseline.json)

GNU Inetutils' argument-help formatter contains four unsigned-byte blank
tests in each of its 26 engine archives. Five distinct compiled versions of
the formatter account for all 26 copies. Replaying the substitution on each
archive's compiler inputs would remove 104 classification-table reads and
52 explicit raw-pointer types. These are source counts. The hostname
archive is the first build under test.
[Per-engine compiler-source hashes](evidence/inetutils-argp-classification-sources.json)

The hostname archive cold-built and reproduced its compiler inputs. The
default C-locale help, usage and version matched, including four clean
Memcheck runs for default help. At a custom right margin, Memcheck reported
an error on the canonical GCC executable. The public comparison stopped
there. The direct formatter stress run also failed on canonical GCC.
All 26 formatter substitutions remain outside the release pending a reliable
comparison for that behavior. [Hostname test result](evidence/inetutils-hostname-ctype-gate.json)

GNU sed's two canonical gnulib builds and its production Rust archive
preserved the caller's errno in all 75 quoting calls, including signed
integer endpoints and buffers too small for the output. Five overflowing
`reallocarray` calls returned ENOMEM and preserved the existing allocation.
All three builds repeated these cases under Memcheck.
[GNU sed errno baseline](evidence/sed-gnulib-errno-baseline.json)

GNU grep and gzip also exercise errno when moving low file descriptors
away from standard input, duplicating a closed descriptor, creating
a pipe, and detecting allocation overflow. Each package's GCC, Clang
and production archives passed five initial errno values. Every build
repeated the checks under Memcheck. The driver checks that the tested
functions are defined in each archive.
[Descriptor and allocation baselines](evidence/gnu-descriptor-errno-baselines.json)

The checked GNU sed, grep and gzip archives linked into one 499-name executable. The saved control reproduced the release ELF exactly. Both dispatch modes passed 712 command comparisons against GCC and Clang, including grep aliases and all 14 gzip names. The candidate measured 24,961,760 bytes stripped. [Complete multicall results](evidence/gnu-errno-multicall.json)

The native C-string manifest can grow within an archive already selected.
`prepare_native_c_strings.py enroll --extend` checks that the new cold
build covers every earlier edit on the same compiler sources and produces
the same archive bytes. The inventory credits only the additional casts.
Extending the eight-literal `badblocks` selection to 92 literals credited
168 additional casts. The regression also rejects a lost module, a
changed compiler input and counting the original 16 casts twice.
[Manifest extension regression](tests/c-string-literals/extensions.py)

A clean curl build with just those three static-array modules reproduced
the complete packed-manual archive. The independent replay checked all
241 compiler inputs and counted 1,812 removed casts and 906 C-interface
pointer extractions. The next native C-string release can enroll this
subset alongside other byte-identical archives.
[Verified curl static-array subset](evidence/curl-static-array-native-c-strings.json)

Extending that curl build to array initializers inside mixed modules preserved
all 906 earlier literals and added 680. Across all 241 compiler inputs, the
1,586-literal selection reproduced the complete packed-manual archive with
3,172 fewer explicit casts. Its incremental reduction over the three-module
selection is 1,360 casts. The source audit replayed both selections and
checked the 680 additional C-interface pointer extractions.
[Verified extension and overlap](evidence/curl-static-array-c-string-extension.json)

The default build selects 89,144 native C strings across 123 archives.
Their 178,288 removed explicit casts leave 89,144 typed pointer extractions at
C interfaces. The ELF and link map reproduced the previous release. Public
dispatch and all 14,022 batch comparisons passed again.
[Linked release evidence](evidence/rustbox-native-c-strings-replays.json)

To select cold-built C-string archives in the multicall, enroll them against
the same compiler inputs as the intended parent release. When that release
shares stdio layouts, rebuild overlapping literal pilots on top of those
layouts first. Enrollment replays every changed module, checks the hashes
of all compiler inputs, and requires a byte-identical archive. The linked
inventory checks both raw casts removed and C-interface pointer extractions
added per package. To add further archives to an existing release, pass
`--extend LINKED_MANIFEST` to enrollment. An existing archive can gain sites after a
joint cold build preserves every previous edit. Submitting the same archive
twice in one enrollment fails.

```sh
python3 -B scripts/prepare_native_c_strings.py enroll "$link" "$manifest" "$pilot"
scripts/build_rustbox_multicall.sh --native-c-strings "$manifest" --shared-stdio "$stdio_manifest"
python3 -B scripts/audit_linked_pointers.py work/analysis/rustbox-multicall-link.json --verify-native-c-strings-from "$link"
```

A failed independent package suite can be rerun with
`scripts/test_inline_release.py --all-packages --package NAME` on the saved
ELF and its original link reports. Supply the initial complete result to
`verify_dirhash_release.py --independent-replay` and the successful rerun
to `--independent-retry`. Verification checks all three hashes, requires a
passing result for each failed package, and records the original exit status
alongside the retry receipt. `RUSTBOX_GREP_TEST_JOBS` controls upstream GNU
grep test concurrency when reproducing its timed signal checks.

The `pipesz --get` fixture preloads a kernel pipe before starting each
process. The earlier fixture wrote concurrently with the command, so the
canonical binary could observe zero queued bytes while Rustbox observed
nine. After the change, all 32 paired runs observed nine bytes and the
entire 53-case util-linux batch passed. Release qualification runs the
dispatcher and all differential batches on the saved executable.
[Original mismatch and corrected results](evidence/util-linux-pipesz-fixture.json)

The LZ4 benchmark dictionary pilot stores its 255 ordered words in 1,598
immutable bytes. Rust slices use checked offsets, and word lengths are
computed at compile time. The original generator still allocates the
padded work buffer that its 16-byte copies require. A compiled C reader
and the Rust dictionary matched on every word and length. The source
change removes 539 raw-pointer type occurrences on the stdio parent, or
11 additional occurrences when native C strings are already selected. The
cold-built archive matched both upstream compilers on 2,625 generator
cases, comparing all 647,605 result bytes and checking the buffer guards.
All 2,625 cases passed Memcheck. Each canonical compiler also agreed on
all 27 CLI cases across the four LZ4 command names.
[LZ4 generator and command results](evidence/lz4-benchmark-dictionary-pilot.json)

The 499-name multicall preview passed 108 command comparisons across both
canonical compilers and both dispatch modes. The synthetic benchmark
generated 10,000,000 bytes and compressed them to 4,658,239 bytes in all
four runs, with successful decompression and checksum checks. The packed
dictionary reduced this preview by 4,096 stripped bytes.
[LZ4 multicall results](evidence/lz4-benchmark-dictionary-multicall.json)

With 1,382 native C-string literals already compiled into LZ4, the dictionary
removes another 11 raw-pointer type occurrences. A fresh build reproduced the
same dictionary archive and the same stripped multicall executable as the
earlier trial. All 2,625 generator and Memcheck cases, 108 multicall command
comparisons and four 10 MB benchmark runs passed again.
[Combined source, archive and executable evidence](evidence/lz4-native-c-string-dictionary.json)

The source audit for this preview counted 261 fewer `.as_ptr()` calls and
three fewer raw borrows alongside the 11 fewer explicit raw-pointer types.
The archive manifest ties the result to four earlier compiler receipts. The
audit replays all 14 LZ4 compiler inputs and checks the canonical dictionary,
the selected archive and the complete source totals for both links.
[Dictionary manifest](batches/lz4-benchmark-dictionary.json) ·
[Selection regression](tests/lz4-dictionary/release.py)

The regular Linux build accepts `--lz4-benchmark-dictionary`. By itself this
option reconstructs the two required LZ4 source selections. With
`--iproute2-routing-protocols` it also includes the 18 routing parents. An
explicit stdio or native C-string manifest can supply the same verified
compiler inputs alongside other packages. The linker checks both archive
hashes and the exported C symbols before substituting LZ4.
The saved-executable test checks that the link selects the pinned archive,
then compares 108 commands and four benchmark runs against the canonical
results. It accepts later builds that retain the qualified LZ4 inputs.
[Saved-executable test](scripts/test_lz4_dictionary_multicall.py)

The ordinary Linux linker reproduced both the complete and stripped LZ4
preview executables byte-for-byte. The saved ordinary build passed all four
10 MB benchmark runs and 108 canonical command comparisons.
[Ordinary Linux link evidence](evidence/lz4-dictionary-normal-link.json)

On that saved release candidate, fresh comparisons for all 18 IPRoute2 netlink archives reproduced their earlier results, including the retried tipc engine. They cover 393,480 canonical lookups, 48 public command cases and 72 Memcheck runs. [Per-archive results](evidence/lz4-release-netlink-archive-recheck.json)

For a built release interrupted during verification, use
`scripts/qualify_pointer_release.sh --resume-built SELECTION PARENT_LINK BUILD_DIRECTORY [PARENT_REPLAYS]`.
It checks the saved ELF and link reports, keeps the first run's logs, and writes fresh verification results under `BUILD_DIRECTORY/retry.*`. A complete passing independent package result can be reused after its executable, parent and release hashes are verified.

Zstd 1.5.7 uses a related 255-word benchmark dictionary. Its separate Rust
generator writes into a bounded slice of potentially uninitialized output.
The candidate removes 13 mutable statics and 574 explicit pointer types
from the selected module. GCC, Clang, the parent archive and the isolated Rust
module agreed on 2,625 boundary cases, a partial paragraph and a 10 MB
block. Memcheck covered both drivers. The original oversize assertion and
zero-length null-buffer behavior were also exercised.
[Canonical generator comparison](evidence/zstd-lorem-generator.json)

A cold rebuild reproduced the selected Zstd control archive. All 46
compiler inputs were replayed, and both generator drivers passed again
against the candidate archive. Each canonical compiler passed 17 public
command comparisons. The public benchmark compressed the 64 KiB and
10 MB generated inputs to the same sizes as the Rust candidate.
[Zstd archive and public benchmark evidence](evidence/zstd-lorem-archive.json)

The Zstd repeat-offset candidate borrows the caller's three-element array in
all three sequence encoder paths. This removes seven raw-pointer type
occurrences and four unchecked offsets. Each of GCC and Clang matched the safe
Rust helper on 131,072 input combinations, including equal repeat offsets and
unsigned wraparound. Both canonical builds and both translated archives produced
the same 72 compressed frames and decoded every frame back to its input.
The candidate also passed Memcheck and all 17 command comparisons per compiler.
[Zstd repeat-offset checks](evidence/zstd-repeat-offsets-archive.json)

The complete 499-name multicall candidate passed all 68 Zstd command
comparisons across both dispatch modes and both canonical compilers. Compressed
benchmark sizes matched at 64 KiB and 10 MB. Both the parent and candidate
measured 24,961,776 bytes stripped. [Full multicall comparison](evidence/zstd-repeat-offsets-multicall.json)

The next Zstd candidate replaces twelve generated copies of the repeat-offset
updater with one safe Rust function used by the sequence encoders, optimal
parser and superblock compressor. The optimal parser copies the three-element
array by value. Together with the preceding change, the candidate removes
80 raw-pointer type occurrences and 160 unchecked offsets. Each canonical
compiler matched both helper results for 131,072 inputs. The four builds
produced identical bytes for 144 frames spanning external sequences and all
nine compression strategies, and decoded every frame back to its input. Both
Memcheck runs passed. [Zstd updater checks](evidence/zstd-repeat-updates-archive.json)

The 499-name multicall with the shared updater passed 68 command comparisons
across applet and subcommand dispatch. Both canonical compilers matched its
benchmark output sizes. The candidate measured 24,961,776
bytes stripped, compared with 24,961,776 for its control.
[Shared updater multicall](evidence/zstd-repeat-updates-multicall.json)

A separate cold build applies the writer after the verified Zstd stdio layout
and 369 selected native C strings across the archive.
Relative to that compiler input it removes 64 explicit pointer types.
All 46 compiler inputs were replayed, both generator drivers passed
Memcheck, and both canonical command suites and benchmark sizes matched.
[Composed archive and exact input receipts](evidence/zstd-lorem-composed-archive.json)

The isolated 499-name link reproduced the complete parent ELF before replacing the archive. All six Zstd command names passed 68 differential cases across both dispatch modes. The 64 KiB and 10 MB benchmarks matched the canonical compression sizes. The candidate measured 24,949,472 bytes stripped.
[Multicall results](evidence/zstd-checked-buffer-multicall.json)

The source replay also checks the Zstd generator after native C-string
conversion. With the 255 dictionary literals already converted, the writer
removes 64 more raw-pointer types and reproduces the original pilot source
byte for byte. With all 273 literals converted it removes 34 more types.
The latter source retains the checked C strings in the size assertion.
These are incremental counts from two alternative compiler inputs.
[Source hashes and counts](evidence/zstd-lorem-c-string-composition.json)

The Zstd command suite uses an initial NUL for the binary grep fixture
and separately checks the exact matching line on plain text. On the older
fixture, canonical GCC zstdgrep printed 1,024 matching lines in 14 of
16 runs and a binary-match diagnostic in two, depending on how the
decompression pipe delivered the late NUL. The revised fixture passed
the GCC and Clang command suite.
[Zstd differential test](tests/zstd-oracle-differential.py)

```sh
python3 -B tests/lz4-dictionary/source.py "$link"
python3 -B scripts/build_lz4_dictionary_pilot.py --link "$link" --archive "$lz4_archive" --output "$pilot"
```

The curl calendar pilot replaces 23 raw offsets in `checkmonth` with a
three-byte array match. Its single caller copies three bytes only after
the existing date scanner has counted three ASCII letters. The Rust helper
forbids unsafe code. Across all 16,777,216 three-byte inputs it returned the
same month number as upstream curl under GCC and Clang, each with signed
and unsigned `char`. Exactly 96 spellings matched. This check covers the
helper. The cold build reproduced the selected 241-source archive before
replacing the month reader. All 106 public `curl_getdate` cases agreed
across both canonical C builds, the Rustbox parent and the candidate.
The candidate passed the same 106 cases under Memcheck and all 12 CLI
cases against each canonical compiler.
[Exhaustive month comparison](evidence/curl-month-exhaustive.json)
[Archive, date API and command results](evidence/curl-month-array-pilot.json)

In the 499-name multicall preview, a local HTTP server captured both
`If-Modified-Since` and `If-Unmodified-Since` for every one of the 96
month spellings. All 192 requests per invocation matched independently
calculated GMT headers for GCC curl, Clang curl, the `curl` symlink and
`rustbox curl`. The isolated linker reproduced the entire packed-manual
parent before substituting the date reader. Its stripped candidate was
24,961,760 bytes, 16 bytes smaller than that parent.
[Multicall HTTP results](evidence/curl-month-array-multicall.json)

```sh
scripts/run_multicall_tool.sh python3 -B /work/tests/curl-calendar/exhaustive.py
python3 -B scripts/build_curl_month_pilot.py --link "$link" --output "$pilot"
```

Run `python3 -B scripts/rank_fixed_array_helpers.py work/analysis/rustbox-multicall-link.json`
to find private functions in generated Rust whose pointer parameters occur
only in constant-offset accesses. The scan groups identical definitions and
ranks them by total accesses across the compiler-selected sources. Each
candidate still needs a check of its callers, allocation sizes and aliasing.
The ranked candidates and compiler-selected archive paths are in
`evidence/rustbox-fixed-array-candidates.json`.

For curl's FTP mode reader, run `tests/curl-ftp-permissions/decoder.py` in
the Linux tool image to compare the nine-byte Rust helper against upstream C.
The four compiler and char-signedness combinations each passed 9,437,184
byte mutations. Running `tests/curl-ftp-permissions/wildcard.py` without
arguments checks the public libcurl baseline. GCC and Clang both delivered
all 4,096 mode values and rejected five malformed directory listings.
[Decoder comparisons](evidence/curl-ftp-permissions-decoder.json) ·
[Canonical FTP transfers](evidence/curl-ftp-wildcard-oracle.json)

GNU tar 1.35 now has a tested fixed-array pilot. Both callers copy two
timestamps into a local array. The private validator borrows that array and
uses checked indexing for all 16 former raw offsets. The compiler forbids
unsafe code in the validator. Its public callers preserve the null-input
path and report invalid nanoseconds through `errno`. This removes seven
explicit raw-pointer types. Timestamp results, errno and filesystem effects
matched canonical GCC and Clang builds in 732 cases each. All 732 cases
also passed Memcheck. The candidate tar and rmt executables passed 18 public
comparisons against each canonical build. The default 499-name executable includes the checked timestamp borrow.
[Release checks](evidence/rustbox-tar-timestamps-replays.json)
[GNU tar timestamp evidence](evidence/tar-borrowed-timespec-pilot.json)

Curl's time-zone parser has a checked Rust lookup over the original three
tables. The caller passes the ASCII word it has already counted. Making
the tables immutable and replacing the private C binary search removes
28 explicit pointer types in the parser module. GCC and Clang, each with
signed and unsigned plain char, agreed for all 7,454,980 one- to four-letter
inputs per build, including the 69 accepted spellings. These counts cover
the isolated lookup. [Time-zone comparison](evidence/curl-timezone-lookup.json)

The source replay composes the month and time-zone changes in the same
date parser and the FTP decoder in a second module. It reproduces all
241 compiler inputs after the previously qualified 1,586 native C strings.
The three readers together remove another 30 raw-pointer types. For the
public API baseline, the production and checked-month archives matched
both canonical builds on 3,010 dates. The checked-month archive repeated
all 3,010 under Memcheck.
[Compiler inputs and public baseline](evidence/curl-checked-parser-composition.json)

The cold-built combined archive passed the 3,010 time-zone dates, the month API and all 4,096 FTP file modes. The public tests ran against GCC, Clang, the original and the candidate, with another run of each API under Memcheck. The source replay includes all 241 compiler inputs.
[Combined archive results](evidence/curl-checked-parser-archive.json)

The complete 499-name parent ELF reproduced byte for byte before the combined substitution. Each dispatch mode passed 24 curl command comparisons and sent 206 canonical conditional requests. The stripped candidate is 24,961,776 bytes. [Multicall execution](evidence/curl-composed-checked-multicall.json)

The cold-built time-zone archive reproduced its control, then matched the original archive and both canonical compilers for all 3,010 public dates. Memcheck repeated those dates and the curl CLI passed 12 cases per compiler.
[Time-zone archive results](evidence/curl-timezone-archive.json)

At the HTTP boundary, both canonical curl builds and both dispatch paths
of the checked-FTP multicall emitted the expected conditional headers for
206 requests each. The cases exercise month spellings and seven named time
zones east and west of UTC.
[HTTP header baseline](evidence/curl-timezone-http-baseline.json)

To reproduce the combined compiler inputs, start with the recorded
pre-string link and select its verified curl parent.

```sh
python3 -B scripts/build_curl_checked_parsers.py --prepare-parent \
  --link work/analysis/native-strings-remaining-parent.json > work/analysis/curl-checked-parent.json
python3 -B scripts/build_curl_checked_parsers.py --replay --link work/analysis/curl-checked-parent.json
```

The curl FTP permission decoder now has a checked nine-byte candidate.
Its only caller checks the available buffer before copying the field.
This removes 24 raw offset reads in the decoder and one raw-pointer type.
The GCC and Clang references agreed with Rust on all 4,096 Unix modes
and 9,437,184 single-byte mutations per compiler and char signedness.
The archive-level test used libcurl's wildcard API over loopback FTP.
Both canonical builds, the linked parent and the candidate reported
all 4,096 permission values and rejected all five malformed listings.
The candidate repeated those transfers under Memcheck. This is an
archive pilot pending multicall integration.
[Source and test evidence](evidence/curl-ftp-permissions-pilot.json) ·
[Public API comparison](tests/curl-ftp-permissions/wildcard.py)

The isolated 499-name link reproduced the complete parent ELF before replacing the archive. The curl command passed 48 comparisons across both dispatch modes. The candidate measured 24,961,776 bytes stripped.
[Multicall results](evidence/curl-checked-buffer-multicall.json)

The isolated 499-name link reproduced the packed-curl parent executable
byte for byte before substituting the tar archive. The resulting tar and rmt
passed all 18 cases through each dispatch mode against each canonical compiler.
Memcheck passed archive creation and extraction. Both the regular file and
the symlink recovered the original nanosecond modification time. The candidate
remained 24,961,776 bytes stripped and grew by 208 bytes unstripped.
[Tar multicall comparison](evidence/tar-borrowed-timespec-multicall.json)

The normal build accepts `--tar-borrowed-timestamps` before its other
selection flags. Its source audit reconstructs all 195 tar compiler inputs
from the pinned parent and verifies the seven removed types. The release
gate repeats the canonical comparisons and Memchecks on the saved ELF.
When the preceding release has the packed-curl preview's executable hash,
the resulting executable must also reproduce the tested tar preview hash.

```sh
python3 -B scripts/tar_timespec_archive.py
python3 -B tests/tar-timestamps/release.py "$packed_curl_parent"
scripts/qualify_pointer_release.sh --tar-borrowed-timestamps "$parent_link" "$new_results"
```

```sh
python3 -B scripts/build_tar_timespec_pilot.py --link "$link" --output "$pilot"
python3 -B scripts/test_tar_timespec_pilot.py "$pilot" "$link"
```

To rank complete static C-string pointer tables, run
`python3 -B scripts/rank_shared_applet_modules.py LINK_REPORT --tables --limit 20`.
This scan groups identical declarations even when their surrounding modules
differ. It includes single-engine tables and records whether the translated
static is public. The scan identified curl's former private manual table, which contained
5,704 literal entries, one null sentinel and 11,409 raw-pointer type occurrences
in its declaration. Public tables such as Flex's scanner skeleton require a
separate check of their ABI consumers.

The curl 8.23.0 pilot packs the manual into one immutable buffer. Its
converter checks all 5,704 record boundaries and escaped bytes against
canonical `src/tool_hugehelp.c`. The complete curl archive reproduced the
selected parent and removed 11,413 raw-pointer type occurrences. The
299,017-byte manual and all 614 public test cases matched canonical GCC
and Clang builds, including option-specific help for 274 long spellings
and 59 short spellings. Closed-pipe and full-device behavior matched, and
five Memcheck runs passed. The isolated stripped curl executable fell from
2,046,200 to 1,894,656 bytes, a saving of 151,544 bytes. In the default multicall, all 614 cases passed through both
`rustbox curl` and the `curl` applet name. All 28 package suites and 14,022
batch differential cases passed. [Pilot evidence](evidence/curl-manual-pilot.json)
[Release replay](evidence/rustbox-curl-manual-replays.json)

```sh
link=work/analysis/rustbox-multicall-link.json
python3 -B scripts/build_curl_manual_pilot.py --link "$link" --output work/analysis/curl-manual-pilot
python3 -B scripts/test_curl_manual_pilot.py work/analysis/curl-manual-pilot --link "$link"
```

The default multicall selects this archive. The explicit build command is
`scripts/build_rustbox_multicall.sh --curl-manual`. To build it from the
saved netlink release, run the local package suites and publish the source
inventory together, use the command below. The results directory must be new.
The optional fourth argument supplies the previous release's address-protocol
comparisons. The verifier checks those archive hashes and test inputs again.
The full 499-name test link matched all 614 cases through both dispatch forms.
That executable was 24,961,776 bytes stripped. The release verifier can reuse
the comparisons when the ELF, archives, canonical binaries, bridge, test driver
and Docker image match the recorded hashes. A change runs the full comparison
again. Pass `--fresh-curl` to `verify_dirhash_release.py` to force a rerun.
[Multicall comparison](evidence/curl-manual-multicall-comparison.json)

```sh
scripts/qualify_pointer_release.sh --curl-manual NETLINK_LINK NEW_DIRECTORY NETLINK_REPLAYS
```


To find work that can be reused across engines, run
`python3 -B scripts/rank_shared_applet_modules.py LINK_REPORT --limit 20`.
The scanner groups compiler-selected modules by package and exact source
bytes and selects groups containing a public C-ABI function. Across 187
groups it measures 199,583 raw-pointer type occurrences in copies beyond the
first archive. IPRoute2's `rt_names.rs` contains 1,389 occurrences in each of
17 identical copies, or 22,224 beyond the first. Two remaining 256-slot name tables in
each copy contain 490 explicit null initializers. These entries contribute
to the source count even before any lookup executes. The tables load local
configuration and keep process state. A shared implementation must preserve
those behaviors and its callers' ownership rules. The 20 leading groups are
in `evidence/rustbox-shared-module-candidates.json`. The production reduction
table counts only verified changes to the linked sources.

`scripts/test_iproute2_address_protocols.sh` checks the first IPRoute2 name
table against canonical `rt_names.c` and the `ip` archive selected by the
multicall link. All 6,320 results matched under four isolated configurations.
Coverage includes all 256 protocol IDs, short output buffers, vendor and
local configuration precedence, duplicate names, raw bytes and diagnostics
for a malformed configuration line.

The IPRoute2 address-protocol conversion stores 256 immutable optional
C-string references in a table initialized on the first lookup that needs
names. The C-compatible configuration loader still fills a temporary raw
pointer array. Rustbox passes 255 as the loader's inclusive upper limit so
every accepted ID fits the 256 slots. Loaded names retain their process
lifetime, and the public C functions still accept raw arguments. Each converted module contains 287
fewer raw-pointer type occurrences. Across the 18 compiler-selected sources, raw
borrows fell by 72 and pointer-accessor calls rose by 162 at the ABI boundary.
Counting each distinct module once removes 574 raw-pointer type occurrences.
Only the `ip` namespace emits the two lookup symbols in the final executable.
Their canonical callers are in
`ip/ipaddress.c`.

The cold builds reproduced all 18 original static archives byte for byte.
Seventeen engines compile identical copies of `rt_names.rs` with Cargo.
The separate `bridge` build uses rustc directly and has a different enclosing
module. Its address-protocol definitions match the same 22,725 source bytes.
The manifests in `batches/iproute2-address-protocols.json` and
`batches/iproute2-address-protocol-copies.json` record the original and
replacement archive hashes and the compiler-selected source hashes.

To reproduce the standalone `ip` experiment, use a fresh output directory.
The candidate passed 6,320 canonical lookup comparisons, 17 public command
comparisons and five Memcheck runs. Its stripped executable grew by 1,168
bytes, from 1,287,904 to 1,289,072. The results are in
`evidence/iproute2-address-protocol-pilot.json`.

```sh
python3 -B scripts/build_iproute2_address_protocol_pilot.py --output work/analysis/ip-address-pilot
scripts/test_iproute2_address_protocols.sh --archive work/analysis/ip-address-pilot
```

The following commands rebuild the other 17 archives, compare them with
canonical IPRoute2, and publish the verified artifacts into the local build
cache. Each of the 17 candidates matched all 6,320 canonical lookup results.
Their 85 Memcheck runs covered the four configuration profiles and a separate
cache-lifetime check per candidate. Use a fresh batch directory for a cold
rebuild.

```sh
link=work/analysis/rustbox-multicall-link.json
batch=work/analysis/ip-address-copies
python3 -B scripts/build_iproute2_address_protocol_batch.py "$link" "$batch" --jobs 3
scripts/test_iproute2_address_protocols.sh --batch "$batch"
python3 -B scripts/build_iproute2_address_protocol_batch.py "$link" "$batch" --cache
```

To reproduce the address-protocol checkpoint, select its 18 archives and
save the original link report from before that conversion. The package suites operate on a saved copy of the resulting
Linux executable.

```sh
scripts/build_rustbox_multicall.sh --iproute2-address-protocol-copies
scripts/test_iproute2_address_protocols.sh --multicall
scripts/test_iproute2_address_protocols.sh --linked-copies
python3 -B scripts/verify_dirhash_release.py ORIGINAL_LINK SAVED_LINUX_ELF NEW_RESULTS_DIRECTORY --jobs 4
```

The `--multicall` check compares both `rustbox ip` and applet-name invocation
with canonical `ip`. The `--linked-copies` check exercises the other 17 archives
selected by the linker. The release verifier runs both. It can reuse the last
JSON line from a completed `--batch` run with `--copy-replay FILE` after checking
the exact parent and candidate archives, canonical sources, test inputs and
Docker image against the current build.

The address-protocol release matched 113,760 lookup results across
the 18 candidate archives. The 90 Memcheck runs reported zero errors.
All 17 public `ip` commands matched the canonical exit status, stdout and
stderr in each of the two dispatch modes. The combined executable passed
all 884 dispatcher checks and all 14,022 Coreutils and util-linux comparisons.
The 28 package suites and ten integration check results are recorded in
`evidence/rustbox-address-protocol-replays.json`.

IPRoute2 shares the route-scope and route-realm table
implementation. A built-in lookup can return before configuration loads. A
later missing ID loads the configuration and can replace a built-in name.
The reverse lookup retains its last matched name across numeric parses.
For example, in a fresh default configuration, looking up `global`, then
`256`, then `global` returns success with ID 0, a parse failure, and success
with ID 256. The Rust cache preserves that observable sequence. Both tables
store immutable C-string references after loading. The loader still fills a
temporary pointer array, and the four public functions retain their C ABI.
Across the 18 engine sources the substitution removes 108 explicit raw
borrows and adds 180 pointer-accessor calls at the C interfaces.

The standalone `ip` archive reproduces the linked parent byte for byte and
removes 553 raw-pointer type occurrences from its compiler-selected source.
It matched 42,048 canonical lookup results, including errno, and 96 public
commands. Four Memcheck runs passed. See
`evidence/iproute2-route-names-pilot.json`. To repeat the experiment with a
fresh output directory, run the following on the local build host.

```sh
python3 -B scripts/build_iproute2_address_protocol_pilot.py --route-names --output work/analysis/route-name-pilot
python3 -B scripts/test_iproute2_route_names.py work/analysis/route-name-pilot
```

For the netlink protocol pilot, build the `ss` engine and run the lookup
driver and public command tests against canonical IPRoute2. The socket
fixture uses the upstream `PROC_NET_NETLINK` override. It makes symbolic
and numeric output reproducible across binaries. The tests cover first-call
overrides of built-in names, duplicate names, non-UTF-8 bytes, short output
buffers, cached reverse lookups and malformed configuration diagnostics.

```sh
python3 -B scripts/build_iproute2_address_protocol_pilot.py --netlink-protocols --engine ss --output work/analysis/ss-netlink-protocols
python3 -B scripts/test_iproute2_netlink_protocols.py work/analysis/ss-netlink-protocols
```

All 18 netlink candidates reproduced their parent archives. Together they
matched 393,480 canonical lookup results and passed 72 Memcheck runs. The
compiler receipts are in [the batch manifest](batches/iproute2-netlink-protocols.json).

The default build links all 18 netlink archives. All 28 package suites and
14,022 batch differential cases passed. Both public dispatch forms matched
canonical `ss` on all 48 socket-fixture commands. The table lookup count
covers all 18 archives. [Release replay](evidence/rustbox-netlink-protocol-replays.json)

Use
`scripts/audit_linked_pointers.py CANDIDATE_LINK --verify-netlink-protocols-from PARENT_LINK`
to replay the compiler inputs and verify the difference.

The routing protocol table `rt_protos` also has 18 copies. Replaying the
source substitution on the packed-curl compiler inputs replaced 319 raw
pointer type occurrences per copy, or 5,742 in total. With the separate
native C-string pass already applied to `ip`, its measured reduction was
267. The totals overlap. The `ip` pilot reproduced its parent archive
before compiling the changed routing table. The default still uses the
previous table until multicall qualification.
[Per-engine source hashes](evidence/iproute2-routing-protocol-candidates.json)

The `ip` candidate matched canonical GCC and Clang builds on all 21,860
forward and reverse lookups and 40 read-only route commands. The four
profiles covered empty, vendor, local and malformed configuration, including
overrides in `rt_protos.d` and non-UTF-8 names. Memcheck reported zero
errors in each profile.
[Routing protocol results](evidence/iproute2-routing-protocol-pilot.json)

Replaying the routing-table change after all 18 byte-identical C-string
archives gives 267 additional type occurrences per engine, or 4,806 in
total. This source estimate records both complete compiler input digests
for each engine. The batch command rebuilds each archive, checks those
digests, and runs the same four canonical configuration profiles. It
reuses completed comparisons after checking the archive and source hashes.
[Composed source inventory](evidence/iproute2-routing-protocol-after-c-strings.json)

All 18 selected IPRoute2 engines completed cold builds and canonical lookup
comparisons on top of their checked C strings. They removed 4,806 further
explicit pointer types. Under four configuration profiles, 393,480 lookup
results matched the GCC and Clang controls. The candidates passed 72
Memcheck runs. The `ip` engine also matched the canonical process on 40
read-only route commands.
[Per-engine build and command results](evidence/iproute2-routing-protocol-archives.json)

Relinking all 18 routing protocol engines together produced a complete
499-name multicall preview. Its 21 IPRoute2 entry points passed 72 command
cases per compiler and dispatch mode, for 288 comparisons in total. The
cases include six real-kernel `routel` queries and six named or numerical
protocol filters. The stripped preview measured 24,979,328
bytes against 24,961,776 for the reproduced parent.
[Complete multicall comparison](evidence/iproute2-routing-protocol-multicall.json)

The default 499-name build uses the 18 checked routing readers. All 28
package suites, 884 dispatch checks and 14,022 differential cases passed.
[Release verification](evidence/rustbox-routing-protocol-replays.json)

On that same 18-engine preview, all 884 dispatcher checks and 14,022
differential cases passed. The records for all 38 batches bind the individual
reports to the saved executable's SHA-256.
[Dispatcher and differential results](evidence/iproute2-routing-protocol-public-batches.json)

`stage_routing_protocol_archives.py` reconstructs the compiler inputs for all 18 engines
from the pinned netlink and C-string records and stages each resulting
archive under its SHA-256. Replaying the selected sources measured 4,806
fewer explicit raw pointer types, 72 fewer raw borrows and 414 fewer
pointer extractions. A separate rebuild of the directly compiled bridge
reproduced its archive from all 24 sources, and the stage rejected an
altered cached copy.
[Staged archive digests and measured source changes](evidence/iproute2-routing-protocol-stage.json)

The release checks resolve each engine’s original name to the exact parent
and replacement archives. They verify the preceding C-string sources and
both archive hashes. To repeat the public commands on a saved executable,
run `python3 scripts/test_routing_protocol_multicall.py ELF
evidence/iproute2-routing-protocol-multicall.json --link RELEASE.json`.
The test also verifies the hash of the executable and the coverage from
both canonical compiler builds.
[Archive selection regression](tests/iproute2-netlink-protocols/routing-release.py)

The regular Linux linker also rebuilt the 499-name candidate in an isolated
build directory. Its stripped and unstripped SHA-256 digests matched the
independent relink. All 288 command comparisons passed again on the saved
executable. Run `scripts/build_rustbox_multicall.sh --iproute2-routing-protocols
--curl-manual` for the routing and packed-curl combination.
[Normal build, inventory and command results](evidence/iproute2-routing-protocol-normal-link.json)

The IPRoute2 `ip` pilot replaces the 256-slot mutable DS field name table
with checked indices and optional borrowed C strings. It preserves lazy
configuration loading, the cached name across numeric conversions, and the
different numeric rules for DS fields and DSCP. All five C interfaces agreed
with GCC and Clang on 21,776 lookup observations across four configuration
profiles. The candidate passed four Memcheck runs and all 36 public route
filters. The compiled `ip` archive removes 265 explicit raw-pointer types.
Source replay found the same opportunity in 18 engines, totaling 4,770
candidate occurrences. Only the `ip` build is counted in this pilot.
[Canonical observations](evidence/iproute2-dsfield-pilot.json) ·
[Per-engine source estimates](evidence/iproute2-dsfield-source-candidates.json)

A 499-name multicall containing the rebuilt `ip` engine matched both canonical compilers on
288 IPRoute2 command comparisons and 144 DS field filter comparisons in four
configuration profiles. Its stripped size was 24,981,488 bytes.
[Full executable comparison](evidence/iproute2-dsfield-ip-multicall.json)

A source replay replaced the IPRoute2 terminal color palettes in all 18 engine
archives. Each palette now stores seven bounded eight-byte rows for each
background brightness. The printer takes a row address at the `fprintf`
boundary. Across the 18 compiler selections this removes 288 static pointer
slots, 54 mutable tables and 18 explicit raw-pointer types after the earlier
C-string conversion. Run `scripts/build_iproute2_colors.py --link LINK
--all-replay` against the checked routing-protocol parent to reproduce the
source results. [Color palette source hashes](evidence/iproute2-color-palette-sources.json)

The original `ip` archive and the GCC and Clang builds of canonical
`lib/color.c` matched all 336 attribute cases per build. These cover seven
attributes, twelve background settings and four color/JSON modes. The probe
compares the formatted bytes, the reported length and the null-format return.
Eight public loopback queries matched, including forced color on dark and
light backgrounds. All three baseline Memcheck runs passed.
[Canonical palette and public-output baselines](evidence/iproute2-color-palette-baseline.json)

All 18 rebuilt IPRoute2 archives matched canonical GCC and Clang on 336 attribute and formatting cases per engine. The `ip` command also matched eight loopback output profiles. The probes passed 72 Memcheck runs across both compilers, the parent archives and the replacements. The checked sources remove 288 static pointer slots. [Archive comparisons](evidence/iproute2-color-palette-archives.json)

Both dispatch modes of the complete executable matched canonical IPRoute2 on 288 command comparisons and 32 color-output comparisons with 18 engine replacements. The candidate measured 24,975,232 bytes stripped. [Complete multicall results](evidence/iproute2-color-palette-archives-multicall.json) The same executable matched all 30 pseudoterminal profiles through each dispatch mode. [Terminal results](evidence/iproute2-color-terminal-archives.json)

A Linux pseudoterminal exercised automatic color with an actual terminal on stdout. The default executable matched both canonical compilers through both dispatch modes in all 30 combinations of background, explicit color mode and unset, empty or nonempty `NO_COLOR`. [Terminal profiles](evidence/iproute2-color-terminal-baseline.json)

The rebuilt `ip` and `bridge` archives matched canonical GCC and Clang on 336 attribute and formatting cases per engine. The `ip` command also matched eight loopback output profiles. The probes passed 8 Memcheck runs across both compilers, the parent archives and the replacements. The checked sources remove 32 static pointer slots. [Archive comparisons](evidence/iproute2-color-palette-first-archives.json) To replay the batch, run `python3 -B scripts/build_iproute2_color_batch.py LINK OUTPUT evidence/iproute2-color-palette-baseline.json --jobs 2` with the pinned routing-protocol link report.

Both dispatch modes of the complete executable matched canonical IPRoute2 on 288 command comparisons and 32 color-output comparisons with two engine replacements. The candidate measured 24,979,328 bytes stripped. [Complete multicall results](evidence/iproute2-color-palette-first-archives-multicall.json) The same executable matched all 30 pseudoterminal profiles through each dispatch mode. [Terminal results](evidence/iproute2-color-terminal-first-archives.json)

All 18 IPRoute2 engine archives then reproduced their controls and passed
the same comparisons on their rebuilt DS field readers. This covers 391,968
canonical lookup observations, 72 Memcheck runs and 36 public `ip` route
filters. Together the archives remove 4,770 raw-pointer type occurrences.
[Per-engine checks and compiled source hashes](evidence/iproute2-dsfield-archives.json)

The LZ4 release candidate has the same 18 IPRoute2 engine archives and the same compiler inputs for the tested DS field replacements. Replaying each source edit reproduced the candidate source hashes and the reduction of 4,770 pointer types. To check reuse on another release, run `scripts/rank_routing_protocols.py --dsfield LINK` and pass its JSON output to `scripts/preview_routing_protocols.py --dsfield --source-replay RANKING`. The preview verifies the original archive comparisons and repeats the public commands on the newly linked executable. [Per-engine source replay](evidence/iproute2-dsfield-lz4-source-replay.json) Run `scripts/test_routing_protocol_multicall.py ELF RECEIPT` to repeat the IPRoute2 and DS field command comparisons on a saved executable. Passing `--link RELEASE` checks the selected archive digests on a later build.

The optional multicall selection stages the verified archives by digest. On the LZ4 parent the full compiler-input recount fell from 747,291 to 742,521. Run `scripts/stage_dsfield_archives.py LINK --built ARCHIVE_BATCH` to reuse the cold builds. Run `scripts/audit_linked_pointers.py CANDIDATE_LINK --verify-dsfield-from PARENT_LINK` to check the complete source delta. [Staging and inventory](evidence/iproute2-dsfield-release-staging.json)

The ordinary linker and the independent relink produced the same 499-name executable with all 18 DS field replacements. Each executable passed 288 IPRoute2 command comparisons and 144 DS field comparisons against canonical GCC and Clang builds. Use `--iproute2-dsfield-names` to select the readers on their verified routing parent. [Executable and canonical command results](evidence/iproute2-dsfield-lz4-normal-link.json)

Rebuilding the variadic ABI layout on the DS field sources qualified 9 of 9 previously tested IPRoute2 archives and removed 206 additional repeated pointer fields in the candidate. [Compiler receipts and source recount](evidence/iproute2-dsfield-variadic-layout-refresh.json)

On the packed LZ4 parent, an independent relink reproduced the parent executable and then linked all 18 DS field readers. The candidate passed 288 IPRoute2 command comparisons and 144 differentiated-services filter comparisons against canonical GCC and Clang builds. Its stripped size is 24,983,648 bytes. [LZ4 executable comparison](evidence/iproute2-dsfield-lz4-multicall.json)

The release verifier resolves the address, scope, realm and netlink lookup tests to the final DS field archive for each of the 18 engines. It checks each engine’s pointer count and the tested executable’s hash before recording a release.

The saved DS field executable and its `ip` and `ss` archives passed 63,908 canonical lookup comparisons across scope, realm and netlink names, with 8 Memcheck runs. Set `RUSTBOX_MULTICALL_TEST_BINARY` to the absolute executable path when running `test_iproute2_route_names.py` or `test_iproute2_netlink_protocols.py` with a saved link. [Saved-executable results](evidence/iproute2-dsfield-saved-lookup-interfaces.json)

The device-group lookup pilot replaces mutable hash chains with owned Rust names in 256 indexed buckets. Across five Linux configurations it matched 31,035 canonical lookup results from GCC and Clang and passed five Memcheck runs. The tests check collision order, local and vendor fallback, signed numeric conversion, retained names and malformed-file diagnostics. Replaying the source edit on all 18 routing engines found 267 fewer raw-pointer occurrences per engine (4,806 total). Applying the DS field and group edits in either order produced identical module bytes. The two group functions retain their C ABI pointers and the loader calls the canonical parser. [Canonical lookup tests](evidence/iproute2-group-names-standalone.json) · [Per-engine source projection](evidence/iproute2-group-names-routing-sources.json)

The complete cold-built ip archive reproduced its control before the rewrite. Its candidate then matched all 31,035 canonical ABI results, five Memcheck runs and 50 read-only ip link group filters. [Translated ip archive](evidence/iproute2-group-names-pilot.json)

The 17 Cargo-built IPRoute2 engines passed 527,595 group-name lookups and 85 Memcheck runs after removing 4,539 raw-pointer occurrences. The direct-rustc bridge engine is tracked separately. [Cargo archive comparisons](evidence/iproute2-group-names-cargo-archives.json)

Together the 18 rebuilt engines passed 558,630 canonical lookup cases and 90 Memcheck runs with 4,806 fewer raw-pointer types. [All engine receipts](evidence/iproute2-group-names-archives.json)

The full 499-name LZ4 candidate with all 18 owned group-name readers passed 288 IPRoute2 command comparisons and 200 device-group filter comparisons across both dispatch modes and both canonical compilers. [Source replay](evidence/iproute2-group-names-lz4-source-replay.json) · [Executable comparisons](evidence/iproute2-group-names-lz4-multicall.json)

The 499-name DS field executable establishes the group command baseline. It passed 200 device-group comparisons through symlink and subcommand dispatch against both canonical ip builds. [Public command baseline](evidence/iproute2-group-names-command-baseline.json)

Use `scripts/qualify_iproute2_combined_names.py LINK OUTPUT` to cold-build both readers in each DS field engine and compare both interfaces with canonical IPRoute2. The full multicall comparator in `scripts/preview_iproute2_combined_names.py` checks group and DS field configuration in one run. Its 632 command comparisons passed on the saved control executable. [Combined command control](evidence/iproute2-combined-name-tables-command-control.json)

The direct-rustc bridge engine reproduced its original archive from all 24 compiler inputs. Its owned group lookup passed 31,035 canonical ABI cases and five Memcheck runs. [Direct bridge comparison](evidence/iproute2-group-names-bridge.json)

The bridge archive with both owned name tables passed 31,035 device-group and 21,776 DS field lookup cases, plus nine Memcheck runs. Its two edits remove 532 raw-pointer type occurrences from this engine. [Combined bridge tests](evidence/iproute2-bridge-combined-name-tables.json)

The arpd archive with both owned name tables passed 31,035 device-group and 21,776 DS field lookup cases, plus nine Memcheck runs. Its two edits remove 532 raw-pointer type occurrences from this engine. [Combined arpd tests](evidence/iproute2-arpd-combined-name-tables.json)

The ip archive with both owned name tables passed 31,035 device-group and 21,776 DS field lookup cases, plus nine Memcheck runs. Its two edits remove 532 raw-pointer type occurrences from this engine. [Combined ip tests](evidence/iproute2-ip-combined-name-tables.json)

On the 703,346-occurrence compiler selection, the device-group source rewrite still removes 267 occurrences in each of the 18 engines. Twelve source sets match the earlier DS-field inputs exactly. The six changed sets are arpd, bridge, dcb, devlink, ip and tc. This 4,806-occurrence projection awaits a combined executable census. [Per-engine source hashes](evidence/iproute2-group-names-fixed-parent-sources.json)

On the optimized compiler selection, the complete ip archive reproduced its control and the owned group rewrite removed 267 more occurrences. The rebuilt candidate was byte-identical to the archive already verified on 52,811 group and DS-field lookups, 86 public filters and nine Memcheck runs. [Compiler and oracle records](evidence/iproute2-ip-group-names-fixed-parent.json)

Both invocation modes passed the group and DS-field filters on the linked executable. [Full executable comparison](evidence/group-ip-fixed-parent-multicall.json)

This linked executable has 703,079 raw-pointer type occurrences across its compiler inputs. [Whole-source census](evidence/group-ip-fixed-parent-compiler-census.json)

The route-table pilot replaces a 256-bucket raw linked-list index with owned names. Across seven configurations and three initialization paths, it matched 173,243 canonical lookups from GCC and Clang and passed seven Memcheck runs. The tests include directory overlays, dangling symlinks, malformed files, unsigned conversion, retained pointers and raw names. All 18 compiler source sets accepted the rewrite (271 fewer occurrences each) and produced identical module bytes when applied before or after the device-group rewrite. The 4,878 projected occurrences await a combined ELF census. [Route-table comparisons](evidence/iproute2-route-tables-standalone.json) · [Compiler source projection](evidence/iproute2-route-tables-optimized-sources.json)

The complete translated ip archive reproduced the same 173,243 canonical lookup results. The archive passed Memcheck on each configuration and all 63 public route-table filters. [Optimized ip archive](evidence/iproute2-ip-owned-route-tables.json)

All 18 cold-built engines with owned routing tables matched both canonical compilers across 3,118,374 lookup cases and passed 126 Memcheck runs. [Verified routing-table archives](evidence/iproute2-owned-route-tables-archives.json) The full multicall with 18 replacement archive(s) passed all 63 route-table filters via both invocation modes against both canonical compilers. [Public executable comparison](evidence/iproute2-all-route-tables-multicall.json)

This linked executable has 698,072 raw-pointer type occurrences across its compiler inputs. [Whole-source census](evidence/route-tables-all-compiler-census.json)

The same executable passed all 884 dispatcher checks and 14,022 batch comparisons. [Public suites](evidence/route-tables-all-public.json) The full multicall with 1 replacement archive(s) passed all 63 route-table filters via both invocation modes against both canonical compilers. [Public executable comparison](evidence/iproute2-ip-route-tables-multicall.json)

This linked executable has 702,679 raw-pointer type occurrences across its compiler inputs. [Whole-source census](evidence/route-tables-ip-compiler-census.json)

For a new linked lookup implementation, `scripts/recount_iproute2_lookup_multicall.py` checks the qualified archive hashes against the final link and replays the source change while counting every compiler input. On the earlier 18-engine DS-field build, it reproduced the release inventory across 4,908 files, 127 archives and three standalone objects, including all four pointer metrics and the counts with identical files counted once. [Independent census comparison](evidence/iproute2-dsfield-link-census-crosscheck.json)

The route-table Cargo builder accepts `--linux-scratch` to keep intermediate files in disposable Linux volumes at the canonical compiler paths. A cold dpll trial reproduced the control, the qualified DS-field candidate and every compiler-source hash on a second parent executable with the same archive inputs. Relative build speed has not been established under matched load. [Scratch build comparison](evidence/iproute2-dpll-linux-cargo-scratch.json)

On those optimized inputs, arpd reproduced both archive hashes from its earlier 52,811 lookup comparisons and nine Memcheck runs. A fresh compiler-source replay confirms that the 267-occurrence group rewrite coexists with the scalar FFI cleanup. [arpd archive comparison](evidence/iproute2-arpd-group-names-fixed-parent.json)

A 499-name multicall containing all 18 rebuilt DS field engines matched both canonical compilers on
288 IPRoute2 command comparisons and 144 DS field filter comparisons in four
configuration profiles. Its stripped size was 24,983,632 bytes.
[Full executable comparison](evidence/iproute2-dsfield-all-multicall.json)

The DS field multicall driver checks the 21 IPRoute2 command names and
runs each route filter through symlink and subcommand dispatch against both
canonical compilers. The routing parent passed all 288 general comparisons
and 144 DS field comparisons. The latter use isolated empty, vendor, local
and malformed configuration files.
[Public baseline for the parent executable](evidence/iproute2-dsfield-public-baseline.json)

The optional `--iproute2-routing-protocols` build flag selects all 18
archives and verifies their C exports before linking. It accepts an
explicit C-string manifest or prepares the required IPRoute2 entries.
[Build option regression](tests/iproute2-netlink-protocols/routing-build-options.py)

With the new routing archives selected, the earlier IPRoute2 interfaces
also matched canonical C across 393,480 netlink and 756,864 scope and realm
lookups. The two suites passed 144 Memcheck runs across the 18 engines.
The address-protocol checks covered the public `ip` commands and the
other 17 archives on the same executable.
[Per-engine lookup and command results](evidence/iproute2-routing-protocol-abi-regressions.json)

With the `ip` engine switched to the new routing protocol reader, all 21
IPRoute2 names passed 288 canonical comparisons in the complete multicall.
The suite covers six live `routel` queries and six route-protocol filters,
both dispatch modes, and the GCC and Clang builds. A second run on the
saved ELF passed with only Rustbox applets on the candidate's `PATH`.
The isolated change removes 267 pointer types in `ip`. Its stripped ELF
grew by 2,176 bytes, from 24,961,776 to 24,963,952.
[Full link and IPRoute2 command results](evidence/iproute2-routing-protocol-ip-multicall.json)

To repeat these comparisons, run
`python3 -B scripts/test_routing_protocol_multicall.py ELF RECEIPT`.
The runner verifies the saved executable, copies it to a Linux volume, and
compares output and status against each compiler's oracle in the same
network namespace. It records fresh hashes for the observed route output.

```sh
python3 -B scripts/rank_routing_protocols.py "$link"
python3 -B scripts/build_routing_protocol_pilot.py --link "$link" --archive "$ip_archive" --output "$pilot"
python3 -B scripts/test_routing_protocol_pilot.py "$pilot" "$link"
python3 -B scripts/build_routing_protocol_batch.py "$link" "$batch" --jobs 2
```

To reproduce the netlink candidates for all 18 engines, use the scope/realm
parent link report and two output directories. The batch builds larger
crates first, reproduces each parent archive and checks each candidate
against the canonical program as soon as its build finishes.

```sh
link=work/analysis/rustbox-multicall-link.json
python3 -B scripts/build_iproute2_route_names.py "$link" work/analysis/netlink-batch \
  --netlink-protocols --compare work/analysis/netlink-comparisons --jobs 4
```

The same substitution applies to the compiler-selected scope and realm
functions in all 18 engine archives of the default multicall. Counting the
two distinct compiler-selected source files once removes 1,106 raw-pointer
type occurrences. Of the four namespaced lookup symbols, `nm --defined-only`
finds one in the final executable, `rustbox_iproute2_ip_private_rtnl_rtscope_n2a`.
The archive totals also cover code the compiler inlines or the linker discards.
The batch builder checks the exact
address-protocol parent and every selected compiler input. `bridge` uses
its recorded rustc command. The other 17 archives use their original Cargo
builds. To repeat the cold build and canonical lookup comparisons, use fresh
output directories.

```sh
link=work/analysis/rustbox-multicall-link.json
python3 -B scripts/build_iproute2_route_names.py "$link" work/analysis/route-name-batch --jobs 4
python3 -B scripts/test_iproute2_route_names.py work/analysis/route-name-batch --link "$link" --batch work/analysis/route-name-test
```

All 18 archives matched 756,864 canonical scope and realm lookup results.
The four configuration profiles covered numeric and named output, short
buffers, configuration overrides, raw name bytes, parse errors and cache
state. The 72 Memcheck runs reported zero errors. For the 96 public `ip`
commands, status, stdout and stderr matched canonical IPRoute2 in both
applet-name and `rustbox ip` dispatch. The results for this executable and
the package suites are in `evidence/rustbox-route-name-replays.json`.

For the combined release, save its address-protocol parent report before
running the default build. The release verifier checks the source deltas,
actual Linux executable, both public dispatch modes, and all package suites.

```sh
scripts/build_rustbox_multicall.sh
python3 -B scripts/verify_dirhash_release.py PARENT_LINK SAVED_LINUX_ELF NEW_RESULTS_DIRECTORY --jobs 4
```

In E2fsprogs the sole caller of the TEA and half-MD4 directory-hash transforms
owns two distinct, initialized stack arrays of four and eight words. The
transforms now borrow those arrays. Forty constant-offset dereferences become
bounds-checked array accesses in each engine. The hash arithmetic is unchanged.

Run `scripts/test_e2fsprogs_dirhash_arrays.sh` to rebuild the release
`debugfs` control from its actual source selection, compile the candidate,
and compare it to canonical E2fsprogs. The candidate passed 98,592 directory
hash comparisons, a further 14,148 under Memcheck, and 12 public `debugfs`
commands. The test covers signed and unsigned hashes, seeds, block boundaries,
raw filename bytes, unsupported versions, and optional or aliased outputs.
The candidate archive differs from the control. Their SHA-256 hashes are in
`evidence/e2fsprogs-dirhash-array-pilot.json`.

To build the fixed-array candidates for all 13 engines, run the command below
inside the local multicall Linux build environment. Each control must reproduce
its production archive after the earlier source cleanups. The candidate build
must use exactly the same compiler inputs. The per-engine receipt records both
archive hashes, the earlier cleanup receipts, the changed module hashes and a
digest of every selected Rust source. Candidate archives are stored separately
under their content hashes.

```sh
python3 -B scripts/e2fsprogs_dirhash_archives.py work/analysis/rustbox-multicall-link.json work/analysis/dirhash-archive-trial --jobs 3
```

The first directory-hash release pinned its 13 converted archives in
`batches/e2fsprogs-dirhash-arrays.json`. Subsequent builds check these parent
records and the exported C symbols.
Across the 13 compiler-selected copies this replaces 520 pointer dereferences
and removes 130 raw-pointer type occurrences and 52 raw borrows. A fresh build
of `badblocks` reproduced its entire compiler receipt and archive.

To verify a migration from the preceding release, save the previous link
report, run `scripts/build_rustbox_multicall.sh`, and copy the resulting ELF
out of the build volume. Run the following on the build host:

```sh
python3 -B scripts/verify_dirhash_release.py PREVIOUS_LINK_REPORT SAVED_ELF NEW_RESULTS_DIRECTORY --jobs 4
```

The verifier replays the compiler inputs against both inventories, runs the
package suites, and exercises the linked `debugfs` and `e2fsck` against their
canonical counterparts. To repeat the directory-hash checks alone, run
`scripts/test_e2fsprogs_dirhash_arrays.sh --multicall`. This also compiles the
two extracted functions with unsafe code forbidden and compares the complete
filesystem images and index dumps after rebuilding a 1,200-entry ext4 directory.
On this release the directory hashes matched canonical C in 98,592 direct
comparisons and another 14,148 under Memcheck. All 12 public `debugfs` cases
matched both output streams. The package and integration results for the original directory-hash
release are in `evidence/rustbox-dirhash-array-replays.json`.

The E2fsprogs Hangul conversion builds a nine-byte or twelve-byte leaf using
fixed-size Rust arrays. The cursor can point into its own scratch buffer, so
the adapter reads all three input bytes first and writes exactly the selected
leaf. The shorter decomposition preserves the remaining three bytes. Both
cursor and validation paths have twelve bytes of scratch storage.

To build this layer in the Linux build environment, pass the previous
directory-hash link report to
`scripts/e2fsprogs_dirhash_archives.py PREVIOUS_LINK NEW_DIRECTORY --jobs 4 --hangul`.
Each compiler run reproduces the preceding archive and its full source digest.
Run `scripts/test_e2fsprogs_hangul.sh NEW_DIRECTORY/manifest.json` on the host
to compare the converted `debugfs` against canonical E2fsprogs. The pilot
covers all 11,172 modern Hangul syllables, four overlapping or disjoint buffer
layouts, destination limits, invalid bytes, normalization and public directory
hashing. Its exact counts and archive hashes are in
`evidence/e2fsprogs-hangul-pilot.json`.

The error-name lookup in `debugfs`, `dumpe2fs` and `tune2fs` now has a separately qualified archive selection. Each uses a 134-byte string table and eighteen one-byte offsets. Both canonical compilers and all parent and candidate archives passed Memcheck on all 18 named values and 4,096 fallback calls per build, including returned-buffer reuse and errno. Tests also compared complete output for regular ext2 images containing known and unknown error codes. [Archive, API and image comparisons](evidence/e2fsprogs-packed-error-names-archives.json) The complete 499-name candidate passed the same 48 file-image comparisons and 168 further canonical E2fsprogs command checks. Its stripped size was 24,961,776 bytes. [Complete executable](evidence/e2fsprogs-packed-error-names-multicall.json)

The error-name baseline covers all 18 defined E2fsprogs codes and 4,096 unknown-code calls per build. Canonical GCC and Clang and all three selected Rustbox archives preserved errno and the lifetime of returned strings under Memcheck. On unmounted ext2 images, both multicall dispatch modes also matched both canonical compilers in 48 comparisons through `debugfs`, `dumpe2fs` and `tune2fs`. [API and filesystem-image baseline](evidence/e2fsprogs-error-name-baseline.json)

The Unicode trie conversion makes the 64,256-byte canonical table immutable and
uses checked table indices for each branch. Its input reader visits only the
bytes requested by the trie, including when the legacy caller passes
`SIZE_MAX`. The differential test compares the exact leaf selected by all six
canonical trie roots and the public validation and case-folding results for
every code point through U+10FFFF, including surrogate encodings. Truncated
inputs end at an inaccessible page. The standalone pilot build and test are
`scripts/check_e2fsprogs_utf8_trie.py` and `scripts/test_e2fsprogs_utf8_trie.sh`.
The measured archive and comparison counts are in
`evidence/e2fsprogs-utf8-trie-pilot.json`. To reproduce all 13 archives, run
`scripts/e2fsprogs_dirhash_archives.py HANGUL_LINK NEW_DIRECTORY --jobs 3 --trie`
inside the Linux build environment. The release preparer verifies the
compiler inputs and archive hash at each preceding stage. The final archive
records are in `batches/e2fsprogs-trie-arrays.json`. The default multicall build
uses this manifest. Each engine adds one private Rust symbol for Hangul
decomposition and one for trie lookup. Reproduce the symbol measurements
with `scripts/e2fsprogs_unicode_symbols.py MANIFEST STAGE` inside the Linux
build environment, using `hangul` or `trie` for the matching manifest.

To verify both migrations from the saved original and intermediate link
reports, run the command below on the build host. It checks both compiler
input inventories and runs the complete package suites on the final ELF.
The results are in `evidence/rustbox-unicode-replays.json`.

```sh
python3 -B scripts/verify_dirhash_release.py HANGUL_LINK FINAL_ELF NEW_RESULTS_DIRECTORY --jobs 4 --chain-from ORIGINAL_LINK
```

Reproduce the linked Rust source inventory with
`python3 -B scripts/audit_linked_pointers.py work/analysis/rustbox-multicall-link.json`.
It checks the archive hashes, reads the Rust compiler's source lists and
counts textual occurrences of `*const` and `*mut`. The current report covers
4,908 source entries from 127 applet archives and three shared objects.
It separately tracks raw borrows, pointer accessors and
raw slice constructors. It excludes native C objects, dependent libraries and
code outside the selected applet crates. See `evidence/rustbox-linked-pointers.json`
for package counts. The inventory command records both the executable hash and
the link-report hash so successive source cleanups can be distinguished when
they compile to identical machine code. For a release that only adds
unused-helper cleanup receipts, save the previous link report before the
build. Both reports can then be replayed against the verified archives.

```sh
link=work/analysis/rustbox-multicall-link.json
cp "$link" work/analysis/before-inline-cleanup.json
scripts/build_rustbox_multicall.sh
python3 -B scripts/audit_linked_pointers.py "$link" \
    --verify-cleanup-from work/analysis/before-inline-cleanup.json
```

The comparison checks the executable and link-map hashes, every linked
archive and the existing cleanup receipts. It independently counts both
source trees and requires each package’s decrease to match its newly
removed pointer types. Run
`scripts/test_iproute2_rtattr.sh --multicall` to replay the nested and live
FDB checks on that executable.

Inside `bridge -d`, the nested FDB activity decoder uses the shared walker
and stores child offsets in safe Rust. A single borrowed byte slice replaces
the generated child-pointer table. The adapter obtains the slice from the
validated parent and the initialized receive backing described below. Both
levels use the same four-byte alignment, so the nested cursor can reach at
most the aligned parent end. The detailed-output regression checks all 256
activity values, duplicate parents and children, nested type flags, an empty
parent, a full-size record and the diagnostic for a rejected child. This
verification covers the FDB extension printer.

E2fsprogs 1.47.4 supplied the same generated checksum modules in 13 engine
crates. The previous link retained 12 copies of the CRC16 table alone. The
release builder removes the per-engine definitions, verifies that the engines
retain their other C exports and links two Rust objects that own all three
checksum functions. Each algorithm reads a borrowed slice. A zero-length
call accepts null and preserves the entire seed.

Run `scripts/test_e2fsprogs_crc16.sh` after building the E2fsprogs oracle and
program translations. It runs offline and uses read-only build inputs. The
test compares the candidate with the pinned C function across 16,977,457
cases, traces a real checksum call during a read-only filesystem check, and
compares both passes of the upstream `f_uninit_checksum_bad` fixture and the
repaired image bytes.
Run `scripts/test_e2fsprogs_crc16.sh --all-engines` to rebuild all 13 checksum
consumers and compare the 28 standalone public names. All 112 command cases
passed alongside the checksum and repaired-image checks. Run
`scripts/test_e2fsprogs_crc16.sh --multicall` to check linkage, trace the
CRC16 and CRC32C paths in the final executable, and compare repaired image
bytes against canonical E2fsprogs.

The shared CRC32 module implements E2fsprogs CRC32C (little-endian) and
Ethernet CRC32 (big-endian). Each of the same 13 generated modules contains
369 raw-pointer type occurrences. In each copy, 30 occur in the checksum
functions and 339 in the preceding generated declarations and helpers. The implementation in `compat/e2fsprogs/crc32.rs`
uses eight-byte chunks and safe table indexing. Run `scripts/test_e2fsprogs_crc32.sh`
for the upstream test vectors and 565,444 comparisons against pinned C,
including all 32 input alignments, single-bit seeds and zero-length inputs.
The production source count above credits only changes present in its recorded
executable. The CRC32 ABI adapter still accepts raw input buffers.

E2fsprogs’ portable 32-bit and 64-bit set, clear and test operations use the previous **masked byte value** as their return value. The Rust candidate preserves that convention and borrows only the selected byte for an update. The six C entry points retain their bitmap address argument. The source replay found 12 fewer raw-pointer type occurrences in each of 13 selected engine archives, for 156 across those compiler inputs. [Bitmap source inventory](evidence/e2fsprogs-bitmap-bits-selected-sources.json)

Run `python3 -B scripts/test_e2fsprogs_bitmap_bits.py` for the standalone comparison with GCC and Clang E2fsprogs. All 393,260 calls agreed, including every possible input byte, unchanged neighboring bytes, read-only bitmap tests and bit indices crossing 2³². The Rust helper passed Memcheck. To check an archive, add `--link LINK --pilot PILOT`. The batch command is `python3 -B scripts/qualify_e2fsprogs_bitmap_bits.py LINK INVENTORY OUTPUT`. [Standalone bitmap results](evidence/e2fsprogs-bitmap-bits-standalone.json)

The cold-built `e2fsck` control and candidate passed all 393,260 bitmap calls against both C compilers. The candidate passed Memcheck. All four programs agreed on stdout, stderr and the unchanged ext4 image after `e2fsck -fn`. [E2fsck engine evidence](evidence/e2fsck-bitmap-bits-engine.json)

All 13 selected archive candidates passed their canonical bit-operation checks and Memcheck, covering 156 raw-pointer occurrences across their compiler inputs. [All bitmap engines](evidence/e2fsprogs-bitmap-bits-engines.json) The debugfs archive passed the same 393,260 comparisons and Memcheck using the three checksum and bit-count objects from the selected release. [Debugfs result](evidence/debugfs-bitmap-bits-engine.json) The parent multicall matched all 84 public cases against each of the GCC and Clang builds across 28 E2fsprogs names. Both dispatch modes preserved the ext4 image. The full-ELF bitmap verifier repeats those comparisons after substituting the qualified archives. [Multicall control](evidence/e2fsprogs-bitmap-multicall-control.json)

The E2fsprogs extended-attribute hash candidate uses slices for attribute names and inline value words. Its two exported entry points preserve the signed and unsigned name algorithms. C callers still supply the header and data pointers. Both upstream compilers and standalone Rust agreed on 280,576 hash results, including high-bit names, word padding, empty values and external inode values. The Rust candidate passed Memcheck. Canonical GCC and Clang debugfs also produced byte-identical ext2 images after setting, replacing and removing attributes. [Standalone hash comparison](evidence/e2fsprogs-xattr-hash-standalone.json) All 13 archives passed both canonical compilers and Memcheck, covering 78 raw-pointer type occurrences. [All archive results](evidence/e2fsprogs-xattr-hash-engines.json) The debugfs archive passed all 280,576 comparisons and Memcheck. The two Rust builds and both canonical debugfs programs produced byte-identical images after writing, replacing and removing extended attributes. [debugfs tests](evidence/debugfs-xattr-hash.json) The dumpe2fs archive passed all 280,576 comparisons and Memcheck. [dumpe2fs tests](evidence/dumpe2fs-xattr-hash.json)

The compiler inventory found the two functions in 13 engines. Substituting their source removes six raw-pointer type occurrences per engine. The 78 occurrences are tracked separately until verified in a multicall selection. Replay the selection with `scripts/build_e2fsprogs_xattr_hash.py --inventory --link LINK` and run `scripts/qualify_e2fsprogs_xattr_hash.py LINK INVENTORY OUTPUT` to cold-build and compare the selected archives. [Per-engine sources](evidence/e2fsprogs-xattr-hash-sources.json) The parent multicall passed 84 E2fsprogs command cases against each canonical compiler, and both dispatch modes produced the same extended-attribute image as the canonical executables. [Public control results](evidence/e2fsprogs-xattr-hash-multicall-control.json)

E2fsprogs uses one shared bitmap counter in `compat/e2fsprogs/bitcount.rs`.
The algorithm counts set bits in safe eight-byte chunks and then in the
remaining bytes. Its unsigned 32-bit result wraps as in upstream C. The
x86-64 function occupies 200 machine-code bytes. The C entry point takes
one raw pointer and a byte length. The build checks the original source
hashes before removing the counter and its two internal helpers from 13
archives. It verifies that only `e2fsck` and `resize2fs` reference the shared
symbol and that the executable defines it exactly once.

Run `scripts/test_e2fsprogs_bitcount.sh --multicall` to compare the linked
Rust object with the pinned E2fsprogs C on 16,452 inputs, including guarded
page boundaries and an all-ones bitmap large enough to wrap the counter.
The same test checks a 32 MiB ext4 image with `e2fsck` and grows it to
40 MiB with `resize2fs`. It compares output, status and the complete image,
traces both callers with Callgrind, and checks both operations with Memcheck.
The report binds the results to the executable and object hashes. Omit
`--multicall` to test a rebuilt provider with standalone copies of the two
engines.

Run the following audit to group finalized files by their SHA-256 and list
every engine path in each group. The counts use the translation inventory's
textual `*const` and `*mut` metric.

```sh
python3 scripts/audit_pointer_duplicates.py \
  work/analysis/e2fsprogs-1.47.4/program-translations \
  work/analysis/iproute2-7.3.0/program-translations
```

| Baseline translation | All pointer occurrences | Counting identical files once per package | Repeated occurrences |
|---|---:|---:|---:|
| E2fsprogs | 401,012 | 102,161 | 298,851 |
| IPRoute2 | 265,323 | 142,065 | 123,258 |

Use this report to pick shared functions for review. A shared file can still
refer to private per-engine state. Verify callers, allocation ownership,
configuration and runtime use before sharing an implementation. Prefer a
small safe rewrite when the input bytes and output values give the function a
clear, independently testable contract. Review allocation lifetimes and
aliasing explicitly for APIs that return pointers into caller-owned buffers.

The compiler-assisted cleanup pilot starts with the original E2fsprogs
`badblocks` crate. The pinned compiler reports unused functions, then a
Rust syntax parser selects private `#[inline]` functions in leaf modules
whose names occur only at their declarations. Removing 12,122 functions
from 56 files reduces the pilot source count from 22,235 to 11,302. The
release archive, standalone executable and stripped executable were each
byte-identical before and after removal. The canonical command comparisons
also cover read-only disk scans. These removals shrink the source requiring
review. They contribute zero bytes of executable-size savings.

Run `scripts/test_e2fsprogs_private_inlines.sh` to reproduce this experiment.
It uses the Linux compiler image and the locked host build dependencies. On
a new host, populate the Cargo cache with
`cargo fetch --locked --manifest-path tools/private-inlines/Cargo.toml`.
The syntax checker is a build tool. The
production inventory above counts only the sources of the recorded link.

The default build verifies archive identity across all 20 E2fsprogs engines.
The 13 engines with shared checksums remove 178,032 raw-pointer type
occurrences from unused private helpers. The other seven remove 3,064.
Together they remove 197,857 unused private function definitions and
44,759,411 bytes of generated Rust across 963 source entries. Each before/after pair has the same archive SHA-256.

`scripts/build_private_inline_tool.sh` builds the syntax checker for the
offline Linux image. The inline checker uses its original Cargo manifest.
The other syntax tools enable the additional `syn` visitor separately. A
different inline checker can produce identical ranges while changing the
producer digest embedded in every dependent receipt. Run
`python3 -B tests/inline-proof-producer.py` to check all 13 direct E2fsprogs
parents against the rebuilt checker. A fresh, offline Linux build from an empty Cargo target reproduced the same checker executable.
[Compiler and receipt hashes](evidence/inline-producer-cold-rebuild.json)

`scripts/check_cargo_private_inlines.py --prepare-e2fsprogs`
rebuilds the seven Cargo archives at their original paths in disposable
mounts. The other 13 use the compiler flags and dependencies of their
checksum builds. Each cleanup saves its source ranges, source digests and
verified archive hash for replay. The `byte_identical_inline_cleanups` section
in `evidence/rustbox-linked-pointers.json` records removed functions, source bytes
and raw-pointer type occurrences per engine. Run `python3 -B tests/linked-pointer-audit.py`
to check that replay preserves the original comparison inputs.

The IPRoute2 release build removes 22,311 private helper definitions and
6,852,678 bytes of staged Rust from 460 source entries. Of its 41,619 removed
raw-pointer type occurrences, 10,422 came from `tc` and 9,261 from `ip`.
The release inventory records each engine’s contribution. The local link report
identifies the exact source-range record used for each archive.

To reproduce the IPRoute2 Cargo checks on a fresh host, first run
`scripts/fetch_iproute2_pointer_deps.sh` after generating the IPRoute2
program translations. This populates the local Docker registry cache from
the pinned `ss` lockfile. Run
`python3 -B scripts/check_cargo_private_inlines.py --prepare-iproute2`
to rebuild the 17 Cargo engines offline. Each comparison uses its own
source copy and target directory mounted at the original Linux paths.
The hardened `bridge` archive uses a separate rustc build.

The Cargo checker runs rustc's dead-code lint on the selected crate, keeps
its dependency builds, and cleans and rebuilds the applet itself. It verifies
that the archive disappeared after cleaning, then checks the rebuilt archive
hash and compiler input list. `fsck` and `lnstat` selected the same ranges
and post-cleanup source hashes as the earlier full-target rebuilds.
`--prepare-inetutils` applies the same archive checks to the 26 engines in
Inetutils’ shared Cargo target. The first pass retains the original newlines.
If its archive differs, the checker keeps the byte positions of all remaining
code by padding each removed range with whitespace, then recompiles and
compares the entire archive again. The release inventory replays the layout
named in each receipt. Both strict predecessor checks can supply receipts
when their original verifier, syntax tool, archive, source and configuration
digests match. Receipts from the first verifier that supported byte-offset
padding also bind the digest of the padding implementation.

For curl 8.23.0, the same checker reads the pinned dependencies from the
offline Cargo registry used by IPRoute2 and Inetutils. To run a disposable
comparison against the curl archive selected by the Linux release, use

```sh
curl_crate=work/analysis/curl-8.23.0/translations/c2rust-0.22.1/curl-8.23.0-stable
python3 -B scripts/check_cargo_private_inlines.py "$curl_crate/target/release/libcurl_8_23_0_normalized_audit.a"
```

The curl archive reproduced its original SHA-256 after removing 4,317 unused
functions across 238 files, including 7,833 raw-pointer type occurrences
and 1,471,444 source bytes. The default build passes this same repository-relative
archive path to `--prepare-archive curl` before linking. Run `scripts/test_curl_multicall.sh` to compare the two public
commands with canonical curl and check the version and local file transfer
paths under Valgrind.

GNU gzip and XZ Utils use the same archive check. The gzip crate lost
520 unused helpers across 45 files and 182,406 source bytes. The XZ crate
lost 3,635 helpers across 102 files and 1,036,340 source bytes. Run
`scripts/test_gzip_multicall.sh` and `scripts/test_xz_multicall.sh` for
108 gzip and 70 XZ command comparisons, compression output checks and
Valgrind. The XZ script also runs the upstream shell tests.

The next four packages share 21 public command names. Each rebuilt archive
matched its original SHA-256 after the following reductions in staged Rust.

| Package | Source files changed | Unused functions removed | Source bytes removed | Raw-pointer types removed | Raw-pointer types remaining |
|---|---:|---:|---:|---:|---:|
| GNU bc 1.08.2 | 20 | 338 | 118,669 | 572 | 2,896 |
| GNU Findutils 4.10.0 | 142 | 2,548 | 805,830 | 4,763 | 15,708 |
| LZ4 1.11.1 | 12 | 114 | 42,608 | 273 | 6,874 |
| ncurses 6.6 | 264 | 5,215 | 1,787,899 | 8,169 | 40,262 |

The four package test scripts cover 169 canonical command comparisons, all 18
shipped GNU bc workloads and the LZ4 upstream essentials suite. They run 19
multicall paths under Valgrind, plus the standalone LZ4 decompression control.

For zstd 1.5.7, removing all 3,431 compiler-selected helpers across 42 files
changed the release archive with both newline-preserving and byte-offset-preserving
edits. Restricting the cleanup to the ten files under `src/programs` reproduced
the complete archive byte-for-byte. This removed 275 unused functions, 98,413
source bytes and 498 raw-pointer type occurrences. The linked zstd crate has
24,786 occurrences remaining. Its six command names pass 17 canonical comparisons,
and compression and decompression pass their Valgrind and byte-output checks.
The rebuilt 499-name binary also passed all 884 dispatch comparisons.

To reproduce the zstd archive check, run

```sh
zstd_crate=work/analysis/zstd-1.5.7/translations/c2rust-0.22.1/zstd-1.5.7-stable
python3 -B scripts/check_cargo_private_inlines.py --source-dir src/programs \
  --prepare-archive zstd "$zstd_crate/target/release/libzstd_1_5_7_normalized_audit.a"
```

The source directory forms part of the receipt key. The release audit checks that
each edited file lies within that directory, then verifies the complete crate's
compiler inputs and the linked archive hash.

To prioritize the remaining Cargo translations, run

```sh
python3 -B scripts/batch_cargo_private_inlines.py work/analysis/rustbox-multicall-link.json
```

The scan uses the compiler's list of source files. It ranks archives by how many
private inline function names appear only at their declaration in a file. Macro
expansion and references from other files can change that estimate. Add
`--prepare --jobs 4` to run independent single-crate builds in parallel, or add
`--package NAME` to retry a specific package. An unsuccessful verifier keeps
its log and makes the overall command exit unsuccessfully. The run directory's
`results.json` records completed, failed and pending packages after each check. Other packages finish
and retain their independently verified receipts. Packages with several archives
share one index and use their dedicated workflow.

Use `--fetch` with the link report to populate the shared dependency cache for
queued candidates. On a fresh build host, use the release selection instead.

```sh
python3 -B scripts/batch_cargo_private_inlines.py --fetch --release-args batches/multicall-inline-archives.args
```

Each fetch runs from the crate directory so Cargo respects its pinned toolchain
and lockfile. This also populates the separate registry cache used by the 2023
nightly compiler for Shadow and Procps-ng. The archive comparisons run offline.

The release preparation and the Linux linker read the same archive arguments
from `batches/multicall-inline-archives.args`. This keeps a candidate out of the
default release until its archive has been explicitly selected. The post-link
audit compares the actual executable, link map and library hashes and checks
each package's reduction against its receipts. Package test launchers use the
release's Linux image. For checks that overlap a build, set
`RUSTBOX_MULTICALL_TEST_BINARY` to the absolute path of a saved Linux executable.
The launcher verifies the file, caches it in a Linux Docker volume named for
its SHA-256, and mounts it read-only at `/rustbox-test-elf/rustbox`. Package
suites use that path even while the linker replaces its own output.
Compare that SHA-256 with the final link report before attributing the tests
to that release.

After linking, run the existing package suites selected by the difference in receipts.

```sh
python3 -B scripts/test_inline_release.py previous-link.json work/analysis/rustbox-multicall-link.json /absolute/path/to/rustbox
```

The runner checks the ELF hash before and after testing. It runs independent
suites in parallel and runs the timing-sensitive suites separately. Use
`--package NAME` to replay one changed package with the same checks.

The 17-package batch removed 20,691 unused private functions across 1,090
compiler-selected source entries, saving 7,434,700 source bytes. Each package
reproduced its entire original release archive. The linked executable and link
map also reproduced their original hashes. All 17 affected package suites and
884 unified dispatcher comparisons passed on this executable. The unified
evidence retains the previous 14,022 Coreutils and util-linux comparisons.
The GNU patch replay used the pinned GNU ed from its oracle image and
exercised the upstream `ed-style` case.

| Package | Unused functions removed | Raw-pointer type occurrences removed | Occurrences after the first pass |
|---|---:|---:|---:|
| acl-2.4.0 | 1,149 | 2,221 | 5,261 |
| attr-2.6.0 | 208 | 444 | 1,815 |
| bison-3.8.2 | 2,782 | 5,775 | 24,769 |
| diffutils-3.12 | 1,956 | 3,616 | 8,825 |
| file-5.48 | 411 | 685 | 6,935 |
| flex-2.6.4 | 374 | 606 | 13,686 |
| gawk-5.4.0 | 989 | 3,668 | 29,789 |
| grep-3.12 | 1,628 | 2,830 | 7,419 |
| kmod-34.3 | 1,038 | 1,599 | 9,672 |
| less-710 | 661 | 1,061 | 8,980 |
| m4-1.4.21 | 452 | 813 | 3,740 |
| patch-2.8 | 913 | 1,826 | 6,337 |
| pkgconf-3.0.11 | 1,057 | 2,097 | 10,646 |
| procps-ng-4.0.7 | 901 | 1,640 | 30,543 |
| sed-4.10 | 980 | 2,436 | 8,351 |
| shadow-4.20.4 | 2,615 | 5,561 | 26,311 |
| tar-1.35 | 2,577 | 4,670 | 19,837 |

The private-inline scanner can also follow calls between private helpers in a
leaf module. It keeps the dependencies of any helper referenced from outside
the group. On the default tar build (`582f6ba`), the source scan found 31,178
candidate pointer declarations across 74 archives. Of these, 1,849 occur in
helpers with more than one identifier reference in their module. Counting
identical source files once gives 16,957 candidates overall. These figures
are estimates pending rustc diagnostics and archive comparisons. Reproduce the
ranking with `python3 -B scripts/rank_closed_inlines.py LINK`.
[Per-archive candidates](evidence/rustbox-closed-inline-candidates.json)

The scalar C ABI audit found 37,532 repeated raw-pointer declarations in 113
archives on the same tar baseline. It groups private, fixed-arity C functions
with matching names, scalar argument and return types, and pointer qualifiers.
For example, the most frequent `memcpy` signature accounts for 4,173 repeated
pointer types. Sharing a declaration keeps one raw C boundary per archive.
These are source estimates across 720 signatures. They can overlap other
candidate changes. Reproduce them with
`python3 -B scripts/rank_scalar_ffi.py LINK`.
[Signature and package counts](evidence/rustbox-scalar-ffi-ranking.json)

The first eleven libc interfaces yielded 15,794 fewer raw-pointer declarations in 109 independently replayed byte-identical archives. The batch examined 111 ranked archives. [Compiler comparisons](evidence/rustbox-scalar-ffi-sweep.json)

The gzip pilot shares eight libc declarations across the selected translation
units. Its complete archive rebuilt byte for byte with 54 fewer raw-pointer
types and the independent replay reproduced the changed source hashes. To run
the eleven-interface batch, pass the scalar ranking to
`scripts/batch_closed_inlines.py LINK RANK OUT --scalar-ffi`. The ranking
identified up to 16,029 repeated pointer types for these interfaces across
111 archives. [Gzip compiler receipt](evidence/gzip-shared-scalar-ffi.json)

The expanded pass qualified 36,896 repeated raw-pointer declarations across 111 byte-identical archives. It covered 113 ranked archives, including 1 previously at their syntax-ranked maximum. [Combined scalar ABI receipts](evidence/rustbox-expanded-scalar-ffi.json)

E2fsck also reproduced its archive after sharing 976 duplicate pointer types.
The E2fsck and gzip source selections together account for 1,030 declarations
on the verified Bison release. Its inventory goes from 754,547 to 753,517
when both archives are selected. Pass `--shared-scalar-ffi MANIFEST` to the
multicall builder to select them. [Two-archive manifest](batches/multicall-initial-scalar-ffi.json)
[Replayed release counts](evidence/rustbox-initial-scalar-ffi-rebase.json)

Expanding the selector to every matching scalar C interface in gzip raises
its verified reduction from 54 to 110 while preserving identical archive
bytes. The broader receipt retains every previous import and replaces the
narrow gzip receipt in the manifest. Its additional reduction is 56.
Use `--all-scalar-ffi --narrow-sweep PREVIOUS_OUTPUT` to skip archives already
at their ranked maximum, then `scripts/select_scalar_ffi_sweeps.py` to retain
the strongest independently verified result for each archive.
[Expanded gzip compiler receipt](evidence/gzip-expanded-scalar-ffi.json) The release-level replay retained E2fsck and lowered the two-archive selection from 753,967 to 753,911 raw-pointer types. Use `scripts/extend_verified_scalar_ffi.py` to extend an active manifest while retaining earlier verified imports. [Release-extension inventory](evidence/gzip-scalar-ffi-release-extension.json)

Both transformations also work together in E2fsck. A fresh build shared the
976 ABI pointer declarations after removing 1,367 declarations in private
helpers. The combined reduction is 2,343, with identical archive bytes.
The ABI pass started from exactly the compiler sources produced by the helper
pass. Including the narrow gzip selection gives 2,397 fewer declarations
across the two engines. Run `scripts/refresh_pointer_selections.py` to
reuse compatible receipts and rebuild engines whose parent sources changed.
[Combined build and source hashes](evidence/e2fsck-combined-private-helpers-scalar-ffi.json)






The first cold build removed 599 private helpers from the E2fsck Rust compiler
inputs, including 1,367 raw-pointer declarations. Twelve of those helpers
referenced one another or appeared elsewhere inside the removed group. The
control and rebuilt archive had identical SHA-256 hashes. An independent
source replay reproduced both compiler input hashes and the removal counts.
This is a candidate for the multicall release. The shipped inventory on the
tar baseline is still 754,997. The Zstd trial removed 4,965 declarations in
4,012 helpers and changed its archive bytes. Flex had no compiler-confirmed
raw-pointer declarations eligible for this pass.
[E2fsck compiler receipt](evidence/e2fsck-closed-inline-groups.json)

The combined optional selection removes 11,667 declarations in 24 byte-identical archives. Its complete 499-name Linux ELF and link map match the tar baseline, with 743,330 pointer types in the selected compiler inputs. [Combined verification](evidence/rustbox-closed-inline-sweep.json)

Zstd's whole-archive cleanup changed the archive bytes. Rebuilding smaller groups together recovered 2,106 unused helpers in 30 modules. Removing those helpers eliminated 2,484 raw-pointer type occurrences and reproduced the original archive byte for byte. Together with the 24 archives above, the tar-baseline candidate removes 14,151 occurrences. Its full compiler-input recount is 740,846. These figures apply to the candidate. [Zstd recovery and source recount](evidence/zstd-closed-inline-recovery.json) The normal Linux link then reproduced the complete 499-name executable and its link map with all 25 archives selected. [Executable and inventory](evidence/zstd-closed-inline-multicall.json) Replaying the 25-archive selection on the routing release carried 22 archives forward and cold-built 3 against updated inputs. Its candidate source recount fell from 747,302 to 733,151. [Routing release replay](evidence/routing-private-helper-recovery.json)

On the LZ4 candidate the combined compiler-input recount fell from 747,291 to 732,086 (15,205 fewer). The selection includes 2 variadic-layout archives, 25 private-helper archives and 1 scalar ABI archive(s). The recount includes only matching parent receipts at each step. [Joint inventory](evidence/lz4-variadic-closed-scalar-composition.json)

Replaying the expanded scalar ABI selection on the same variadic and private-helper sources qualified 111 archives and reduced the combined candidate count from 747,291 to 696,173. [Expanded joint recount](evidence/lz4-expanded-scalar-joint-recount.json)

On the tested DS field executable, the initial selection chose compatible compiler receipts for 57 archives. Its source count fell from 742,521 to 726,729, with 536,011 when identical files are counted once. [Verified initial selection](evidence/dsfield-optimized-initial.json)

On the tested DS field executable, the expanded selection chose compatible compiler receipts for 92 archives. Its source count fell from 742,521 to 708,717, with 551,280 when identical files are counted once. [Verified expanded selection](evidence/dsfield-optimized-expanded.json)

Five GNU tar option tables now use immutable Rust string references in a candidate archive. The C argument matcher borrows a temporary array only for the duration of its call. This removes 99 raw-pointer type occurrences. The control and candidate matched both canonical builds across 132 cases, including ambiguous abbreviations, diagnostic bytes, warning toggles and backup files. The combined option path passed Memcheck. [GNU tar option-table tests](evidence/tar-argmatch-tables-pilot.json)

The multicall repeated all 132 option cases through subcommand and applet dispatch, plus 72 tar/rmt oracle checks and two Memcheck runs. [Multicall option tests](evidence/tar-argmatch-tables-multicall.json)

Both rewrites together removed 155 raw-pointer type occurrences on four GNU tar compiler inputs. The same candidate archive matched all 12 exclusion profiles and 132 option cases against GCC and Clang, and passed both Memcheck runs. [Combined GNU tar archive](evidence/tar-combined-name-tables-pilot.json)

Rebuilding scalar ABI declarations on the DS field compiler inputs qualified 2 of 2 additional engines in the ip-tc batch. The candidate retained 705,124 raw-pointer occurrences after this batch. [DS field ABI ip-tc results](evidence/dsfield-optimized-scalar-ip-tc.json)

Rebuilding scalar ABI declarations on the DS field compiler inputs qualified 16 of 16 additional engines in the other-engines batch. The candidate retained 703,020 raw-pointer occurrences after this batch. [DS field ABI other-engines results](evidence/dsfield-optimized-scalar-other-engines.json) The two additional archive selections are stored in [the ip/tc manifest](batches/dsfield-ip-tc-scalar-ffi.json). Combining these entries with the preceding 78 reconstructs the tested 80-archive scalar manifest byte for byte.

The saved 499-name executable for this source selection passed all 884 dispatch checks and 14,022 differential cases. [Full public comparisons](evidence/dsfield-optimized-expanded-public.json)

The ordinary multicall build selected all three compatible cleanup layers and reproduced the tested executable and link map byte for byte. [Normal build and compiler census](evidence/dsfield-optimized-expanded-normal.json)

On this compiler selection, 106 archives contain up to 2,751 repeated pointer types in private C variadic declarations. The scanner preserves the ellipsis and the fixed argument types. The first Cargo and direct-rustc trials reproduced their original controls; 2 candidate archives were byte-identical and eliminated 29 repeated pointer types. Use `scripts/rank_scalar_ffi.py LINK --variadic` and `scripts/batch_closed_inlines.py LINK RANKING OUTPUT --variadic-ffi`. [Variadic ranking](evidence/rustbox-variadic-ffi-ranking.json) · [Initial archive comparisons](evidence/variadic-ffi-first-archives.json)

The full variadic sweep qualified 2,741 fewer declarations across 105 byte-identical archives. [Compiler sweep](evidence/rustbox-variadic-ffi-sweep.json)

The initial variadic compiler selection reduced the checked multicall source count from 708,717 to 708,688 with 2 byte-identical archives. The final build option is `--shared-variadic-ffi MANIFEST`. [Variadic initial census](evidence/dsfield-initial-variadic-ffi-recount.json)

Ten repeated ncurses C struct definitions can share their existing Rust definitions on this compiler selection. The ncurses archive remained byte-identical. A full recount reduced the candidate from **708,688 to 708,188** raw-pointer type occurrences (550,759 when identical source files count once). The affected fields still have their C ABI pointer types. [Ncurses candidate census](evidence/dsfield-ncurses-leaf-recount.json)

Replaying the IPRoute2 `ip` and `tc` declaration changes with both variadic archives and the ncurses layouts brought the same executable’s source count to **704,595**. All selected archive bytes matched their controls. [Joint candidate recount](evidence/dsfield-ip-tc-variadic-ncurses.json)

The common compiler selection with 5 additional scalar-interface archives, 3 additional variadic-interface archives and 3 additional shared-layout archives has **702,861** raw-pointer type occurrences. Every selected archive retained its control bytes. [Combined routing-expanded census](evidence/dsfield-joint-routing-expanded.json)

The next whole-build recount covers 702,612 raw-pointer type occurrences across compiler inputs. Sharing C declarations in ifstat and lnstat removed 191 occurrences. Sharing struct definitions in e2freefrag and e4defrag removed another 58. All four archives retained their original bytes. The earlier ip and tc variadic receipts require fresh builds on their current scalar declarations. The extension tool preserves existing selections and checks the combined before-and-after counts for every package. [Updated compiler census](evidence/dsfield-routing-successor.json)

Rebuilding the E2fsprogs declaration selections and recounting the best compatible archive combination brought the whole-compiler count to **696,753** on the public-tested binary. [E2fsprogs compiler selection](evidence/dsfield-e2fs-declarations-optimized.json)

Cold builds on the current scalar declarations qualified 2 previously incompatible variadic archives. The new compiler selection has 702,388 raw-pointer type occurrences. [Rebuilt variadic declarations](evidence/dsfield-ip-tc-refreshed-variadic.json)

The cold tune2fs archive matched its control after sharing 860 raw-pointer type occurrences in private C declarations. The complete compiler recount on the tested executable is **701,752**. [tune2fs census](evidence/dsfield-tune2fs-scalar-successor.json) · [Extension tool](scripts/extend_pointer_selection.py)

The netshaper declaration cleanup and badblocks layout cleanup removed another 92 and 25 raw-pointer type occurrences, respectively. Both archives rebuilt byte-for-byte and the whole compiler recount reached **702,495**. [Verified combined recount](evidence/dsfield-netshaper-badblocks.json)

The cold declaration builds for badblocks, tune2fs, netshaper matched the original archives. Recounting those compiler inputs gave **701,126** raw-pointer type occurrences on the tested executable. [Combined declaration census](evidence/dsfield-initial-e2fs-netshaper.json)

Adding the byte-identical Gawk archive removed 85 more duplicate raw-pointer types in variadic declarations, bringing the verified compiler count to **701,041**. The incremental selector can now replace a weaker set of declarations or layouts on the same archive. It checks the gain against the whole build and charges back the previous reduction. On badblocks, the 534 declaration occurrences displaced a layout that already saved 25. Use `scripts/extend_pointer_selection.py --replace-weaker` to reproduce that selection. [Combined Gawk and E2fsprogs recount](evidence/dsfield-gawk-e2fs-merged.json)

<a id="combined-pointer-checkpoints"></a>

498 applets (`100.0%` of in-scope upstream utilities; `Flex 2.6.4`: `flex`, `flex++`, `lex`; and `Bison 3.8.2`: `bison`, `yacc` enrolled alongside `lz4`, `gzip`, `zstd`, `xz`, `file`, `e2fsprogs`, `inetutils`, `iproute2`, `curl`, `tar`/`rmt`, `gawk`/`gawkbug`, `m4`, `bc`/`dc`, `findutils`, `ncurses`, `procps-ng`, `shadow`, `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`, permanently excluding SELinux `chcon`/`runcon` and SQLite `lastlog2`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (`0` raw pointers and `0` `unsafe` across 317 safe files, plus 43 `sorry`-free Lean 4 proof files including `LexerParserGen`), eliminating `1,330,263 / 1,330,263` (`100.0%`) `c2rust` raw-pointer occurrences (`0` remaining across all 168 dropped archives/objects) and linking into a freestanding `#![no_std]` `#![no_main]` static Linux `x86_64` ELF with `0` `DT_NEEDED` entries and `0` dynamic relocations (`5,764,984` stripped bytes, saving `19,210,264` bytes vs the `24,975,248` B baseline; `30,664/30,664` Clang+GCC differential cases, `454/454` Valgrind checks with `0` errors and `0` leaks, and `886/886` multicall dispatch checks passed). [Standalone & Valgrind checks](evidence/native-wave-498.json) · [498-applet freestanding static multicall checks](evidence/hybrid-multicall-498-native.json).

493 applets (`lz4 1.11.1`: `lz4`, `lz4c`, `lz4cat`, `unlz4`; `gzip 1.14`: `gunzip`, `gzexe`, `gzip`, `uncompress`, `zcat`, `zcmp`, `zdiff`, `zegrep`, `zfgrep`, `zforce`, `zgrep`, `zless`, `zmore`, `znew`; `zstd 1.5.7`: `unzstd`, `zstd`, `zstdcat`, `zstdgrep`, `zstdless`, `zstdmt`; and `xz 5.8.4`: `lzcat`, `lzcmp`, `lzdiff`, `lzegrep`, `lzfgrep`, `lzgrep`, `lzless`, `lzma`, `lzmadec`, `lzmainfo`, `lzmore`, `unlzma`, `unxz`, `xz`, `xzcat`, `xzcmp`, `xzdec`, `xzdiff`, `xzegrep`, `xzfgrep`, `xzgrep`, `xzless`, `xzmore` enrolled alongside `file`, `e2fsprogs`, `inetutils`, `iproute2`, `curl`, `tar`/`rmt`, `gawk`/`gawkbug`, `m4`, `bc`/`dc`, `findutils`, `ncurses`, `procps-ng`, `shadow`, `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 312 safe files, plus 42 `sorry`-free Lean 4 proof files including `CompressStreams`), eliminating 1,285,084 `c2rust` raw-pointer occurrences across 164 unplugged archives/objects and stripped `procps-ng`/`small-01` crates plus `libsqlite3.so.0`, `liblzma.so`, and `libzstd.so` `DT_NEEDED` in the 498-applet hybrid multicall (8,379,848 stripped bytes, saving 16,595,400 bytes vs the baseline; 30,634/30,634 Clang+GCC differential cases and 449/449 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-493.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-493-native.json).

446 applets (`file 5.48`: `file`; and `e2fsprogs 1.47.4`: `badblocks`, `chattr`, `compile_et`, `debugfs`, `dumpe2fs`, `e2freefrag`, `e2fsck`, `e2fsprogs-fsck`, `e2image`, `e2initrd_helper`, `e2label`, `e2mmpstatus`, `e2scrub`, `e2scrub_all`, `e2undo`, `e4crypt`, `e4defrag`, `filefrag`, `fsck.ext2`, `fsck.ext3`, `fsck.ext4`, `fuse2fs`, `logsave`, `lsattr`, `mk_cmds`, `mke2fs`, `mkfs.ext2`, `mkfs.ext3`, `mkfs.ext4`, `mklost+found`, `resize2fs`, `tune2fs` enrolled alongside `inetutils`, `iproute2`, `curl`, `tar`/`rmt`, `gawk`/`gawkbug`, `m4`, `bc`/`dc`, `findutils`, `ncurses`, `procps-ng`, `shadow`, `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 306 safe files, plus 41 `sorry`-free Lean 4 proof files including `E2fsMagic` ext2 geometry block size and group cover bounds and magic buffer slice bounds), eliminating 1,226,401 `c2rust` raw-pointer occurrences across 156 unplugged archives/objects and stripped `procps-ng`/`small-01` crates plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (9,517,208 stripped bytes, saving 15,458,040 bytes vs the baseline; 30,412/30,412 Clang+GCC differential cases and 443/443 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-446.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-446-native.json).

413 applets (`inetutils 2.8`: `dnsdomainname`, `ftp`, `ftpd`, `ifconfig`, `inetd`, `inetutils-hostname`, `inetutils-logger`, `ping`, `ping6`, `rcp`, `rexec`, `rexecd`, `rlogin`, `rlogind`, `rsh`, `rshd`, `syslogd`, `talk`, `talkd`, `telnet`, `telnetd`, `tftp`, `tftpd`, `traceroute`, `uucpd`, `whois`; and `iproute2 7.3.0`: `arpd`, `bridge`, `ctstat`, `dcb`, `devlink`, `dpll`, `genl`, `ifstat`, `ip`, `lnstat`, `netshaper`, `nstat`, `rdma`, `routel`, `rtacct`, `rtmon`, `rtstat`, `ss`, `tc`, `tipc`, `vdpa` enrolled alongside `curl`, `tar`/`rmt`, `gawk`/`gawkbug`, `m4`, `bc`/`dc`, `findutils`, `ncurses`, `procps-ng`, `shadow`, `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 302 safe files, plus 40 `sorry`-free Lean 4 proof files including `InetIproute` RFC syslog PRI bounds, IPv4/IPv6 prefix clamping, and `routel` fixed-width padding), eliminating 817,769 `c2rust` raw-pointer occurrences across 130 unplugged archives/objects and stripped `procps-ng`/`small-01` crates plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (13,309,040 stripped bytes, saving 11,666,208 bytes vs the baseline; 29,872/29,872 Clang+GCC differential cases and 410/410 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-413.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-413-native.json).

366 applets (`curl 8.23.0`: `curl`, `curl-config`; `tar 1.35`: `tar`, `rmt`; and `gawk 5.4.0`: `awk`, `gawk`, `gawkbug` enrolled alongside `m4`, `bc`/`dc`, `findutils`, `ncurses`, `procps-ng`, `shadow`, `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 298 safe files, plus 39 `sorry`-free Lean 4 proof files including `ArchiveNetAwk` 512-byte ustar padding, HTTP byte-range upper bounds, and AWK `substr` bounds), eliminating 506,450 `c2rust` raw-pointer occurrences across 84 unplugged archives/objects and stripped `procps-ng`/`small-01` crates plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (17,618,080 stripped bytes, saving 7,357,168 bytes vs the baseline; 29,474/29,474 Clang+GCC differential cases and 363/363 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-366.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-366-native.json).

359 applets (`m4 1.4.21`: `m4`; `bc 1.08.2`: `bc`, `dc`; `findutils 4.10.0`: `find`, `locate`, `updatedb`, `xargs`; and `ncurses 6.6`: `captoinfo`, `clear`, `infocmp`, `infotocap`, `ncursesw6-config`, `reset`, `tabs`, `tic`, `toe`, `tput`, `tset` enrolled alongside `procps-ng`, `shadow`, `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 293 safe files, plus 38 `sorry`-free Lean 4 proof files including `DevTextTools` `LOCATE02` single-byte/two-byte delta escaping, terminfo 16-bit alignment padding and magic validation, and `bc` multiplication scale bounds), eliminating 343,584 `c2rust` raw-pointer occurrences across 73 unplugged archives/objects and stripped `procps-ng`/`small-01` crates plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (20,916,592 stripped bytes, saving 4,058,656 bytes vs the baseline; 29,332/29,332 Clang+GCC differential cases and 356/356 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-359.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-359-native.json).

341 applets (`procps-ng 4.0.7`: `free`, `hugetop`, `pgrep`, `pidof`, `pidwait`, `pkill`, `pmap`, `procps-kill`, `procps-uptime`, `ps`, `pwdx`, `slabtop`, `snice`, `sysctl`, `tload`, `top`, `vmstat`, `w`, `watch`, `skill`; and `shadow 4.20.4`: `chage`, `chgpasswd`, `chpasswd`, `faillog`, `getsubids`, `gpasswd`, `groupadd`, `groupdel`, `groupmod`, `grpck`, `grpconv`, `grpunconv`, `lastlog`, `newgidmap`, `newuidmap`, `newusers`, `passwd`, `pwck`, `pwconv`, `pwunconv`, `sg`, `shadow-chfn`, `shadow-chsh`, `shadow-login`, `shadow-newgrp`, `shadow-nologin`, `shadow-su`, `shadow-vigr`, `shadow-vipw`, `useradd`, `userdel`, `usermod` enrolled alongside `sed`, `grep`, `diffutils`, `patch`, `less`, `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 287 safe files, plus 37 `sorry`-free Lean 4 proof files including `ProcpsShadow` Howard civil-date epoch days, `subid` range allocation, `pmap` exit-code lattice, and `crypt` hash body validation), eliminating 266,286 `c2rust` raw-pointer occurrences across 63 unplugged archives/objects and stripped `procps-ng`/`small-01` crates plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (21,601,360 stripped bytes, saving 3,373,888 bytes vs the baseline; 28,894/28,894 Clang+GCC differential cases and 338/338 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-341.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-341-native.json).

289 applets (`sed 4.10`: `sed`; `grep 3.12`: `grep`, `egrep`, `fgrep`; `diffutils 3.12`: `cmp`, `diff`, `diff3`, `sdiff`; `patch 2.8`: `patch`; and `less 710`: `less`, `lessecho` enrolled alongside `attr`, `acl`, `pkgconf`, `kmod`, 100% of GNU Coreutils 9.12, and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 282 safe files, plus 36 `sorry`-free Lean 4 proof files including `TextDiffPatch` `cmp` octal packing, `diff_merge_status` commutative/associative lattice bounds, ASCII case folding, and `sed` `first~step` line matching), eliminating 202,231 `c2rust` raw-pointer occurrences across 62 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (22,433,312 stripped bytes, saving 2,541,936 bytes vs the baseline; 28,634/28,634 Clang+GCC differential cases and 286/286 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-289.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-289-native.json).

278 applets (`attr 2.6.0`: `attr`, `getfattr`, `setfattr`; `acl 2.4.0`: `chacl`, `getfacl`, `setfacl`; `pkgconf 3.0.11`: `pkgconf`, `pkg-config`, `bomtool`, `pccritic`, `spdxtool`; and `kmod 34.3`: `kmod`, `depmod`, `insmod`, `lsmod`, `modinfo`, `modprobe`, `rmmod` enrolled alongside 100% of GNU Coreutils 9.12 and 100% of non-SQLite `util-linux 2.42.4`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 276 safe files, plus 35 `sorry`-free Lean 4 proof files including `PosixAclKmod` POSIX ACL 64-bit xattr entry pack/unpack bitvector roundtrips, effective-permission mask bounds, and kernel module name normalization rules), eliminating 150,550 `c2rust` raw-pointer occurrences across 55 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` (with `rustbox_acl_private_*` C-ABI shims in the quarantined `rustbox-multicall-abi` boundary serving legacy `libtar` until `tar` migrates) in the 498-applet hybrid multicall (23,699,808 stripped bytes; 28,298/28,298 Clang+GCC differential cases and 275/275 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-278.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-278-native.json).

260 applets (`util-linux 2.42.4` batch 14: `agetty`, `cfdisk`, `fdisk`, `findmnt`, `login`, `lsblk`, `lsfd`, `runuser`, `sfdisk`, `su`, `sulogin`, `vigr` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–13, and all 106 non-SELinux GNU Coreutils 9.12 applets — completing 100% of both GNU Coreutils and non-SQLite `util-linux`) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 271 safe files, plus 34 `sorry`-free Lean 4 proof files including `UtilLinuxFdiskLsfd` Linux extended `major`/`minor`/`makedev` bitvector roundtrips, `S_IFMT` masking idempotence, and MBR `0x80` bootable-flag LBA preservation), eliminating 116,795 `c2rust` raw-pointer occurrences across 51 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (23,943,088 stripped bytes; 28,034/28,034 Clang+GCC differential cases and 257/257 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-260.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-260-native.json).

248 applets (`util-linux 2.42.4` batch 13: `chfn`, `fsck`, `hexdump`, `hwclock`, `lscpu`, `lslogins`, `lsns`, `script`, `swapon`, `unshare` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–12, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 260 safe files, plus 33 `sorry`-free Lean 4 proof files including `UtilLinuxSwapUnshare` `swapon` priority/discard bitpacking, `CHFN_RESTRICT` bitmask bounds, and `unshare` clone-flag merge idempotence), eliminating 103,826 `c2rust` raw-pointer occurrences across 50 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (24,903,096 stripped bytes; 27,956/27,956 Clang+GCC differential cases and 245/245 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-248.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-248-native.json).

238 applets (`util-linux 2.42.4` batch 12: `cal`, `dmesg`, `fsck.minix`, `hardlink`, `irqtop`, `lsipc`, `more`, `mount`, `pg`, `umount` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–11, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 250 safe files, plus 32 `sorry`-free Lean 4 proof files including `UtilLinuxCalMount` calendar header centering partition/balance, `/dev/kmsg` facility/priority packing, `fsck` exit-code composition, and `MS_MGC_VAL` stripping idempotence, alongside POSIX ERE and `REG_NEWLINE` regex support), eliminating 95,744 `c2rust` raw-pointer occurrences across 49 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (24,938,056 stripped bytes; 27,836/27,836 Clang+GCC differential cases and 235/235 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-238.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-238-native.json).

228 applets (`util-linux 2.42.4` batch 11: `blkid`, `column`, `eject`, `logger`, `losetup`, `nsenter`, `partx`, `setpriv`, `wipefs`, `zramctl` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–10, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 240 safe files, plus 31 `sorry`-free Lean 4 proof files including `UtilLinuxStoragePriv` syslog `PRI` facility/level roundtrips, `column` 8-column tab-stop alignment/monotonicity, and Linux `capget`/`capset` v3 word/bitmask bounds, alongside a shared `blkid_probe` superblock and MBR/GPT partition-table scanner), eliminating 88,704 `c2rust` raw-pointer occurrences across 48 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (25,181,240 stripped bytes; 27,724/27,724 Clang+GCC differential cases and 225/225 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-228.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-228-native.json).

218 applets (`util-linux 2.42.4` batch 10: `enosys`, `ipcs`, `last`, `lastb`, `lsclocks`, `lslocks`, `lsmem`, `mkfs.minix`, `mkswap`, `setterm`, `uuidd` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–09, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 229 safe files, plus 30 `sorry`-free Lean 4 proof files including `UtilLinuxMinixClock` POSIX dynamic clock ID encoding/roundtrip, seccomp `SECCOMP_RET_ERRNO` action encoding/decoding, and Minix bitmap block ceiling math), eliminating 81,838 `c2rust` raw-pointer occurrences across 47 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (25,165,000 stripped bytes; 27,616/27,616 Clang+GCC differential cases and 215/215 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-218.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-218-native.json).

207 applets (`util-linux 2.42.4` batch 09: `blkzone`, `ipcrm`, `fstrim`, `prlimit`, `fsck.cramfs`, `mkfs.cramfs`, `util-linux-kill`, `rtcwake`, `wdctl`, `ul` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–08, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 219 safe files, plus 29 `sorry`-free Lean 4 proof files including `UtilLinuxCramfsTerm` cramfs 6/26-bit inode packing, 4-byte alignment, and Adler-32 bitvector roundtrips, alongside a safe-Rust RFC 1950/1951 zlib codec and `term(5)` binary terminfo reader), eliminating 74,561 `c2rust` raw-pointer occurrences across 46 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (25,082,536 stripped bytes; 27,486/27,486 Clang+GCC differential cases and 204/204 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-207.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-207-native.json).

197 applets (`util-linux 2.42.4` batch 08: `setarch` and all 21 installed public personality aliases `i386`, `ia64`, `linux32`, `linux64`, `mips`, `mips32`, `mips64`, `parisc`, `parisc32`, `parisc64`, `ppc`, `ppc32`, `ppc64`, `s390`, `s390x`, `sparc`, `sparc32`, `sparc32bash`, `sparc64`, `uname26`, `x86_64` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batches 06–07, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 208 safe files, plus 28 `sorry`-free Lean 4 proof files including `UtilLinuxSetarch` `personality(2)` domain/flag bitwise partition, disjointness, and option-clearing invariants), eliminating 70,142 `c2rust` raw-pointer occurrences across 45 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (25,033,304 stripped bytes; 27,368/27,368 Clang+GCC differential cases and 194/194 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-197.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-197-native.json).

175 applets (`util-linux 2.42.4` batch 07: `chmem`, `chrt`, `col`, `fallocate`, `fincore`, `getopt`, `mkfs.bfs`, `rfkill`, `whereis`, `write` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, batch 06, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 207 safe files, plus 27 `sorry`-free Lean 4 proof files including `UtilLinuxFsCol` BFS inode-block coverage/default bounds, `col` 8-column tab-stop alignment/compression, and `mincore` resident-bit masking), eliminating 69,688 `c2rust` raw-pointer occurrences across 44 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (25,025,992 stripped bytes; 27,260/27,260 Clang+GCC differential cases and 172/172 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-175.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-175-native.json).

165 applets (`util-linux 2.42.4` batch 06: `blkpr`, `blockdev`, `chcpu`, `coresched`, `flock`, `ldattach`, `namei`, `readprofile`, `scriptreplay`, `wall` enrolled alongside `util-linux` batches 01–04, batch 05 without SQLite `lastlog2`, and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 197 safe files, plus 26 `sorry`-free Lean 4 proof files including `UtilLinuxSys` file-type masking, `readprofile` 32-bit byte-swap involution/halfword partitioning, and `carefulputc` caret-escape roundtrip), eliminating 65,818 `c2rust` raw-pointer occurrences across 43 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (24,943,736 stripped bytes; 27,142/27,142 Clang+GCC differential cases and 162/162 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-165.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-165-native.json).

155 applets (`util-linux 2.42.4` batch 05 without SQLite `lastlog2`: `blkdiscard`, `look`, `pipesz`, `rename`, `scriptlive`, `tunelp`, `utmpdump`, `uuidparse`, `vipw` enrolled alongside `util-linux` batches 01–04 and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 187 safe files, plus 25 `sorry`-free Lean 4 proof files including `UtilLinuxParse` UUID variant/version bounds and `libsmartcols` column width lower bounds), eliminating 62,660 `c2rust` raw-pointer occurrences across 42 unplugged archives/objects plus `libsqlite3.so.0` `DT_NEEDED` in the 498-applet hybrid multicall (24,898,648 stripped bytes; 27,026/27,026 Clang+GCC differential cases and 152/152 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-155.json) · [498-applet hybrid multicall checks](evidence/hybrid-multicall-155-native.json).

146 applets (`util-linux 2.42.4` batch 04: `bits`, `chsh`, `colcrt`, `getino`, `ipcmk`, `mountpoint`, `swapoff`, `taskset`, `uclampset`, `waitpid` enrolled alongside `util-linux` batches 01–03 and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 178 safe files, plus 24 `sorry`-free Lean 4 proof files including `UtilLinuxBits` bitmask clear/partition/XOR involution, nibble indexing, and `colcrt` column-rub bounds), eliminating 59,903 `c2rust` raw-pointer occurrences across 40 unplugged archives/objects in the 499-applet hybrid multicall (24,848,568 stripped bytes; 26,930/26,930 Clang+GCC differential cases and 143/143 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-146.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-146-native.json).

136 applets (`util-linux 2.42.4` batches 02–03: `addpart`, `copyfilerange`, `delpart`, `fdformat`, `findfs`, `fsfreeze`, `ionice`, `isosize`, `lsirq`, `mesg`, `mkfs`, `newgrp`, `nologin`, `pivot_root`, `raw`, `renice`, `resizepart`, `swaplabel`, `switch_root`, `uuidgen` enrolled alongside `util-linux` batch 01 and all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 168 safe files, plus 23 `sorry`-free Lean 4 proof files including `UtilLinuxUuidIso` UUID version/variant stamping, ISO-9660 `isoLe32` decoding, and `ioprio` bitpacking roundtrips), eliminating 57,664 `c2rust` raw-pointer occurrences across 39 unplugged archives/objects in the 499-applet hybrid multicall (24,801,816 stripped bytes; 26,816/26,816 Clang+GCC differential cases and 133/133 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-136.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-136-native.json).

116 applets (`util-linux 2.42.4` batch 01: `choom`, `colrm`, `ctrlaltdel`, `exch`, `fadvise`, `line`, `mcookie`, `rev`, `setpgid`, `setsid` enrolled alongside all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 148 safe files, plus 22 `sorry`-free Lean 4 proof files including `UtilLinuxText` `mcookie` lowercase hex roundtrip and `colrm` tab-alignment/column-filter invariants), eliminating 54,250 `c2rust` raw-pointer occurrences across 37 unplugged archives/objects in the 499-applet hybrid multicall (24,711,064 stripped bytes; 26,614/26,614 Clang+GCC differential cases and 113/113 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-wave-116.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-116-native.json).

106 GNU Coreutils applets (batch 08: `basenc`, `chown`, `cut`, `date`, `env`, `pr`, `ptx`, `stty`, `tr`, `unexpand` enrolled alongside `true`, `false`, batches 01–03, 04 without SELinux `runcon`, 05–07, and 09–23 — completing all 106 non-SELinux GNU Coreutils 9.12 applets) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 137 safe files, plus 21 `sorry`-free Lean 4 proof files including `BasencCut` nibble/bit codec roundtrip and `cut` 1-based range membership invariants), eliminating 52,876 `c2rust` raw-pointer occurrences across 36 unplugged Coreutils archives/objects in the 499-applet hybrid multicall (24,691,992 stripped bytes; 26,500/26,500 Clang+GCC differential cases and 103/103 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-106.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-106-native.json).

96 GNU Coreutils applets (batches 14, 15, 16, 19, 20, 21, and 23: `cp`, `install`, `mv`, `od`, `printf`, `seq`, `sort` enrolled alongside `true`, `false`, batches 01–03, 04 without SELinux `runcon`, 05–07, 09–13, 17–18, and 22) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 125 safe files, plus 20 `sorry`-free Lean 4 proof files including `ExtFloat` `bf16` bit-widening roundtrip/sign preservation and `od` block-alignment padding invariants), eliminating 45,473 `c2rust` raw-pointer occurrences across 34 unplugged Coreutils archives/objects in the 499-applet hybrid multicall (24,943,344 stripped bytes; 24,300/24,300 Clang+GCC differential cases and 93/93 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-96.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-96-native.json).

89 GNU Coreutils applets (batches 03, 11, and 17: `chgrp`, `dir`, `id`, `ls`, `md5sum`, `mkdir`, `nohup`, `sha1sum`, `sha224sum`, `sha256sum`, `sha384sum`, `sha512sum`, `stat`, `vdir`, `wc` enrolled alongside `true`, `false`, batches 01–02, 04 without SELinux `runcon`, 05–07, 09–10, 12–13, 18, and 22) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 115 safe files, plus 19 `sorry`-free Lean 4 proof files including `WcStat` `wc` tab-stop advancement, `stat` permission mask idempotence/bounds, and `mkdir` default mode bounds), eliminating 36,934 `c2rust` raw-pointer occurrences across 23 unplugged Coreutils archives/objects in the 499-applet hybrid multicall (25,038,264 stripped bytes; 21,140/21,140 Clang+GCC differential cases and 86/86 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-89.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-89-native.json).

74 GNU Coreutils applets (batches 09, 10, and 22: `[`, `b2sum`, `chmod`, `cksum`, `dd`, `df`, `du`, `numfmt`, `split`, `tail` enrolled alongside `true`, `false`, batches 01–02, 04 without SELinux `runcon`, 05–07, 12–13, and 18) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 107 safe files, plus 18 `sorry`-free Lean 4 proof files including `CksumNumfmt` CRC-32 XOR decomposition / involution and `numfmt` tenths rounding bounds), eliminating 31,931 `c2rust` raw-pointer occurrences across 15 unplugged Coreutils archives in the 499-applet hybrid multicall (25,060,064 stripped bytes; 17,060/17,060 Clang+GCC differential cases and 71/71 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-74.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-74-native.json).

64 GNU Coreutils applets (batch 07: `csplit`, `expand`, `expr`, `head`, `join`, `ln`, `rm`, `shred`, `test`, `who` enrolled alongside `true`, `false`, batches 01–02, 04 without SELinux `runcon`, 05–06, 12–13, and 18) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 96 safe files, plus 17 `sorry`-free Lean 4 proof files including `Expand` tab-stop advancement and `ShredExpr` block rounding/periodicity/null-predicate theorems), eliminating 24,522 `c2rust` raw-pointer occurrences across 10 unplugged Coreutils archives in the 499-applet hybrid multicall (25,169,536 stripped bytes; 13,520/13,520 Clang+GCC differential cases and 61/61 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-64.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-64-native.json).

54 GNU Coreutils applets (batch 06: `cat`, `dircolors`, `fmt`, `nl`, `pinky`, `realpath`, `shuf`, `tac`, `timeout`, `uniq` enrolled alongside `true`, `false`, batches 01–02, 04 without SELinux `runcon`, 05, 12–13, and 18) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 84 safe files, plus 15 `sorry`-free Lean 4 proof files including `randint`/`randperm_bound` and `cat_show_byte`/`path_prefix` theorems), eliminating 18,685 `c2rust` raw-pointer occurrences across 9 unplugged Coreutils archives in the 499-applet hybrid multicall (25,135,968 stripped bytes; 11,300/11,300 Clang+GCC differential cases and 51/51 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-54.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-54-native.json).

44 GNU Coreutils applets (batch 05: `base32`, `chroot`, `fold`, `kill`, `paste`, `rmdir`, `sum`, `tee`, `touch`, `uname` enrolled alongside `true`, `false`, batches 01–02, 04 without SELinux `runcon`, 12–13, and 18) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 69 safe files, plus 13 `sorry`-free Lean 4 proof files including universal `bv_decide` theorems for Base32 and BSD/SysV checksums), eliminating 13,942 `c2rust` raw-pointer occurrences across 8 unplugged Coreutils archives in the 499-applet hybrid multicall (25,067,200 stripped bytes; 8,560/8,560 Clang+GCC differential cases and 41/41 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-44.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-44-native.json).

34 GNU Coreutils applets (`factor` from batch 18 and `base64`, `comm`, `groups`, `mktemp`, `pathchk`, `pwd`, `stdbuf`, `truncate`, `tsort` from batch 04, excluding SELinux `runcon`, enrolled alongside `true`, `false`, and batches 01–02 and 12–13) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 54 safe files, plus 11 `sorry`-free Lean 4 proof files including universal `bv_decide` theorems for Base64 and soundness theorems for prime factorization), eliminating 9,933 `c2rust` raw-pointer occurrences across 7 unplugged Coreutils archives in the 499-applet hybrid multicall (25,049,424 stripped bytes; 6,500/6,500 Clang+GCC differential cases and 31/31 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-wave-35.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-34-native.json).

24 GNU Coreutils applets (`mkfifo` and `mknod` from batches 12–13 enrolled alongside `true`, `false`, and batches 01–02) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers and 0 `unsafe` across 40 safe files, plus 9 `sorry`-free Lean 4 proof files including universal `bv_decide` theorems for `modechange` and Linux `makedev`), eliminating 5,755 `c2rust` raw-pointer occurrences across 5 unplugged Coreutils archives in the 499-applet hybrid multicall (25,038,960 stripped bytes; 4,480/4,480 Clang+GCC differential cases and 21/21 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-batches-01-02-12-13.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-24-native.json).

22 GNU Coreutils applets (`true`, `false`, batches 01–02) now run in `#![no_std]` `#![forbid(unsafe_code)]` safe Rust (0 raw pointers in `crates/rustbox-core`, `crates/rustbox-applets`, and `src/`) backed by `sorry`-free Lean 4 proofs in `proofs/`, eliminating 5,103 `c2rust` raw-pointer occurrences across `true-false`, `coreutils-small-01`, and `coreutils-small-02` in the 499-applet hybrid multicall (25,035,200 stripped bytes; 3,800/3,800 Clang+GCC differential cases and 19/19 Valgrind checks passed). [Standalone & Valgrind checks](evidence/native-coreutils-batches-01-02.json) · [499-applet hybrid multicall checks](evidence/hybrid-multicall-22-native.json).

The 499-name selection retains the qualified glibc table rewrites in **12 archives**, removing 24 source type occurrences. [Replayed source hashes](evidence/cascaded-source-519295.json).

The 13-package glibc table group passed **2,256** canonical command comparisons on one multicall executable. [Archives, executable and package checks](evidence/ctype-table-multicall-837fda1c227dbd00.json)

The bounded GNU option permutation linked into one executable with all 28 rebuilt archives. It matched upstream in **354** package commands and **112** argument-order comparisons. [Inputs and executable checks](evidence/gnulib-getopt-permutation-multicall.json).

Fresh compiler diagnostics confirmed 26 unused private inline helpers in inetutils-2.8. Removing them reduced the selected source count by **30** to **519,319** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-519319.json).

The first 100 public GNU Coreutils names passed **24,160** canonical comparisons on one executable. All 18 package archives match the audited source selection. This verification reused 17,380 previously fingerprinted comparisons. The baseline still contains raw-pointer types. [Executable, package inputs and GNU checks](evidence/coreutils-wave-100-canonical-60de4c1ead3e.json).

Fresh compiler diagnostics confirmed 80 unused private inline helpers in inetutils-2.8. Removing them reduced the selected source count by **96** to **519,349** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-519349.json).

The compiler-source count is **519,445** after incorporating the compatible revised routing prefix matches. [Selected archives and gains](evidence/cascaded-source-519445.json).

The revised 14-engine routing build passed **288** canonical command comparisons on one multicall executable. [Executable, source and archive hashes](evidence/iproute2-prefix-match-530365-linked.json).

The qualified GNU path walks reduce the selected compiler sources by **21** raw-pointer type occurrences across 499 names. [Replayed compiler selection](evidence/cascaded-source-520025.json).

The Linux multicall with bounded GNU path scans in **7** archive inputs passed **844** canonical comparisons. [Archive hashes and command suites](evidence/gnulib-basename-multicall-55cfb1e00c7a5804.json).

Fresh compiler diagnostics confirmed 93 unused private inline helpers in inetutils-2.8. Removing them reduced the selected source count by **135** to **520,046** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-520046.json).

Borrowed Inetutils option walks and compatible compiler passes removed **92** more pointer occurrences from the 499-name source selection, bringing it to **520,181**. [Compiler inputs and per-archive gains](evidence/cascaded-source-520181.json).

The bounded GNU Inetutils option walks in whois passed **266** canonical comparisons and **8** narrow- and wide-margin usage comparisons in the linked multicall executable. [Archive, executable and command hashes](evidence/inetutils-argp-usage-multicall-cf1285f86675a2f8.json).

The multicall ELF with **548,233** raw-pointer occurrences in its compiler sources passed **884 dispatch checks, 14,022 public comparisons and 18,944 canonical comparisons**. The new selection reproduced the same physical archive bytes. [Executable, archive gains and complete public results](evidence/compatible-physical-public-548233-8724a649051d.json).

Borrowed Inetutils option walks and compatible compiler passes removed **1,897** more pointer occurrences from the 499-name source selection, bringing it to **520,273**. [Compiler inputs and per-archive gains](evidence/cascaded-source-520273.json).

The first 100-name GNU Coreutils wave has **16,952** parsed raw-pointer types across 18 archives, including **5,228** in foreign declarations. The inventory identifies pointer walks by function and compiler source. [Wave baseline and traversal ranking](evidence/coreutils-100-pointer-audit-fa8de6f65061.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **645,549** across 499 names, down **6**. [Per-archive reductions and the tested executable](evidence/grouped-public-645549.json).

After enrolling the compatible bounded IPRoute2 prefix matches, the compiler-source census is **522,170**. [Archive gains and sources](evidence/cascaded-source-522170.json).

The bounded prefix match in arpd, dcb, devlink, dpll, genl, ifstat, ip, lnstat, netshaper, nstat, rtacct, rtmon, ss, tc, vdpa passed **288** canonical multicall comparisons. [Engine archives and executable](evidence/iproute2-prefix-match-arpd-dcb-devlink-dpll-genl-ifstat-ip-lnstat-netshaper-nstat-rtacct-rtmon-ss-tc-vdpa.json).

The bounded GNU Inetutils option walks in ifconfig, ping, rcp, rexec, rexecd, rlogin, rlogind, rsh, rshd, syslogd, talk, talkd, telnet, telnetd, tftp, tftpd, traceroute, uucpd, whois passed **266** canonical comparisons and **152** narrow- and wide-margin usage comparisons in the linked multicall executable. [Archive, executable and command hashes](evidence/inetutils-argp-usage-multicall-59aae9a7aad6eb48.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **645,555** across 499 names, down **8**. [Per-archive reductions and the tested executable](evidence/grouped-public-645555.json).

The 499-name compiler selection now contains **523,820 raw-pointer occurrences**. Another 1 cold archives account for 2 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-523820.json).

Fresh compiler diagnostics confirmed 251 unused private inline helpers in curl-8.23.0. Removing them reduced the selected source count by **726** to **523,822** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-523822.json).

The 499-name compiler selection now contains **524,548 raw-pointer occurrences**. Another 1 cold archives account for 20 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-524548.json).

The exact archive bytes in the publicly tested multicall matched 3 additional cold archive builds. The compiler-source count is **645,563** across 499 names, down **140**. [Per-archive reductions and the tested executable](evidence/grouped-public-645563.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **645,703** across 499 names, down **162**. [Per-archive reductions and the tested executable](evidence/grouped-public-645703.json).

The shared Rust case-conversion helper passes only unsigned bytes to libc and preserves EOF and out-of-range integers. GNU localedef mirrors the upper signed-byte entries when constructing the case tables. Across 20 locales, four simultaneous threads and both Rust toolchains, the helper matched the actual glibc tables in **1,640,960 comparisons** with GCC/Clang and static/dynamic linkage. The dynamic programs repeated **820,480** comparisons under Memcheck. [Linux table and errno checks](evidence/glibc-case-conversion-values.json) · [GNU locale table construction](https://github.com/bminor/glibc/blob/glibc-2.39/locale/programs/ld-ctype.c#L3403-L3412)

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **645,865** across 499 names, down **60**. [Per-archive reductions and the tested executable](evidence/grouped-public-645865.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **645,925** across 499 names, down **54**. [Per-archive reductions and the tested executable](evidence/grouped-public-645925.json).

GNU version output reads at most nine author names. Across 31 compiler archives in six GNU packages, the counted formatter can borrow just the names it prints and use slice indexing for **1,674 raw offset reads**. A zero count permits a null author table. The variadic wrapper retains its ten-slot ABI buffer and passes its address with `as_ptr()`, eliminating **93 explicit pointer type occurrences**. Two source replays agreed on the emitted functions, including on parents with the pending GNU parser, path and character-table edits. These are source projections. Run `python3 scripts/gnulib_version_authors.py CONTROL SELECTION OUTPUT` and repeat with `--combined` to check composition. [Per-function source hashes](evidence/gnulib-version-authors-source.json) · [Combined compiler inputs](evidence/gnulib-version-authors-combined.json)

The author formatters matched the six canonical C sources in **15,744 GCC/Clang comparisons** and repeated all 15,744 under Memcheck. The cases include null and guard-page-terminated tables, a count of `SIZE_MAX`, raw author bytes and a stdio callback that changes the first entry. The rebuilt Inetutils `dnsdomainname` archive was byte-identical to its immediate parent. Its exported formatters passed 2,624 direct comparisons and another 2,624 under Memcheck, and its command passed 400 comparisons. The GNU parser batch now includes this edit in upcoming cold builds. Reproduce the function tests with `scripts/test_gnulib_version_authors.py` and the archive tests with `scripts/test_compiled_version_authors.py`. [Six-package C comparisons](evidence/gnulib-version-authors-oracle.json) · [First cold archive and command checks](evidence/gnulib-version-authors-first-archive.json)

The GNU tar and 26 Inetutils compiler archives contain 192 copies of the short-option predicate. Two source replays agree on 137 unused private definitions that can be removed and 55 retained definitions that can use scalar classification. Each retained definition loses two glibc table dereferences and one pointer offset. The grouped parser build applies these edits alongside its other pending passes. Reproduce the independent scan with `scripts/gnulib_argp_short.py CONTROL SELECTION OUTPUT` and add `--combined` to check composition. [Per-module hashes](evidence/gnulib-argp-short-source.json) · [Combined compiler inputs](evidence/gnulib-argp-short-combined.json)

The first cold **dnsdomainname** archive removed six unused pointer declarations and replaced both live table walks. Its linked program matched GCC and Clang in **400 comparisons** covering help, usage, version, invalid options and non-UTF-8 option bytes in 20 locales. The full multicall count awaits grouped qualification. [Cold compiler input](evidence/gnulib-argp-short-first-archive.json) · [Canonical command results](evidence/gnulib-argp-short-archive-commands.json)

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **645,979** across 499 names, down **59**. [Per-archive reductions and the tested executable](evidence/grouped-public-645979.json).

The read-only control volume’s GNU awk archive contained one altered object. A fresh namespace build from the pinned compiler archive reproduced all 697 private symbols and restored the entire reference executable, SHA-256 `97ea665cc595e04dc4b95a8f607a4b6c36842dc06932919b7290338d8248d695`. Grouped static and dynamic links bind the verified archive to its original path. To reproduce it, run `scripts/reproduce_gawk_link_input.py CONTROL OUTPUT` in the pinned Linux link environment. [Input, object and complete ELF hashes](evidence/reproduced-gawk-link-input.json)

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,038** across 499 names, down **58**. [Per-archive reductions and the tested executable](evidence/grouped-public-646038.json).

The scheduled Coreutils and util-linux waves include glibc table replacements in the same cold build as their option-processing changes. Independent recipe replays matched **seven expressions in four Coreutils archives** and **25 in five util-linux archives**. Coreutils retains the same type count for these seven edits. The util-linux changes remove four raw-pointer type occurrences from table declarations. Run `python3 scripts/glibc_ctype_values.py --package-waves CONTROL SELECTION OUTPUT` to reproduce the nine compiler inputs. [Wave membership and composed source hashes](evidence/glibc-ctype-package-wave-sources.json)

The broad static link rejected a cached `netshaper` input that differed from the release at two byte offsets. The original host archive matched its pinned SHA-256. Restore a selected original with `python3 scripts/grouped_link_archive_cache.py seed CONTROL --original ARCHIVE_PATH`. A fresh Linux reader verified the repaired 23,801,982-byte archive and reused it on the next invocation. [Original and cached hashes, offsets and readback](evidence/recovered-netshaper-archive-cache.json)

Two source replays on the 499-name selection matched **759 glibc table-access expressions in 51 archives**. They cover 527 classification masks, 119 byte case-conversion macros and 113 guarded conversion functions. Removing table declarations after their last use would eliminate **128 raw-pointer type occurrences**. The 26 Inetutils archives and GNU tar retain 445 of these expression changes and 98 type removals when combined with their parser and path replacements. The first rebuilt `dnsdomainname` archive replaced 15 expressions, dropped four pointer types from the table interface and passed 400 GCC/Clang command comparisons across 20 locales. Run `python3 scripts/glibc_ctype_values.py CONTROL SELECTION OUTPUT` to reproduce the inventory, or add `--grouped-gnu` for the combined parser inputs. [All archive and module changes](evidence/glibc-ctype-table-source.json) · [Composed GNU sources](evidence/glibc-ctype-table-gnu-combined.json) · [First archive and commands](evidence/glibc-ctype-table-first-archive.json)

The glibc table replacement uses scalar calls that retain the exact classification mask and the caller’s errno. Both Rust compilers built the emitted helper. Against GCC and Clang it passed **1,818,624 comparisons** over all 256 bytes and twelve masks, including concurrent threads with distinct locales. Memcheck repeated all 1,818,624. Run `python3 scripts/test_portable_ctype_values.py OUTPUT` in the project Linux image. [Per-compiler classification results](evidence/glibc-portable-classification.json)

GNU Inetutils and tar use the same short-option predicate. The Rust replacement reads the option flags first and calls libc’s scalar `isprint` only for keys from 1 through 255. Four GCC/Clang and Rust compiler combinations each passed 493,120 comparisons across 20 thread locales, then repeated them under Memcheck. The cases cover every byte, negative and oversized keys, errno, and documentation options with an uninitialized key. Both canonical headers produced the same C predicate. [Headers, compiler profiles and results](evidence/gnulib-argp-short-oracle.json)

The multicall executable with **566,884 selected raw-pointer occurrences** passed **18,614** canonical comparisons across 25 packages. [All selected archive inputs, executable and command receipts](evidence/ffi-physical-566884-6365e3945367be68.json).

The two queued util-linux waves now include borrowed long-option lookups. **29 applet modules across 10 archives** qualify. Each borrows its fixed table, returns an optional reference to the matching option and preserves the caller’s diagnostic for a missing name. Every selected table is declared `static const` in canonical util-linux. The first 100-name wave projects **168** fewer raw-pointer occurrences and the 55-name wave projects **35**. All 29 diagnostic wrappers type-checked with Linux Rust 1.99. The lookup matched upstream in **255,552** compiler-pair comparisons, repeated under Memcheck. The package verifier also runs 224 public conflict and repeat-option comparisons on the linked executable. [Source changes](evidence/util-linux-longopt-source.json) · [Compiler and Memcheck results](evidence/util-linux-longopt-oracle.json) · [Package waves](evidence/util-linux-longopt-waves.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,096** across 499 names, down **64**. [Per-archive reductions and the tested executable](evidence/grouped-public-646096.json).

The glibc 2.44 static executable looked for the French and Japanese character-conversion modules under `/usr/lib/gconv`, which is absent in the Ubuntu test root. The canonical shared GNU executable opened the installed multiarch module cache and converters. Pointing the static trial at the Ubuntu modules triggered a glibc loader assertion in seven command cases. This diagnostic run records 48 results and six file-access traces. [Module paths, hashes and command results](evidence/static-locale-module-probes.json).

The bounded GNU basename functions matched all nine canonical releases under both Rust compilers, GCC and Clang. The 36 package/compiler combinations produced six distinct executables. Each passed **18,957** guarded-buffer comparisons and repeated them under Memcheck (**113,742** comparisons per run). The harness also checked the exact selected gzip control archive and reused its verified result on a second run. [Canonical tests](evidence/gnulib-basename-oracles.json) · [Compiled gzip archive](evidence/gnulib-basename-gzip-archive-control.json).

New Inetutils builds can apply the GNU option permutation, help columns, parser-group lookup and basename changes together. A single source replay matched the independently reviewed changes in four distinct modules in each of **26 archives**. The combined projection removes **390 raw-pointer type occurrences**, including 78 for basename. The grouped build checks the actual compiled path functions and preserves completed archives from the earlier profile. [Combined source inputs](evidence/inetutils-bounded-parser-paths-source.json).

The 499-name compiler selection now contains **524,568 raw-pointer occurrences**. Another 2 cold archives account for 1,642 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-524568.json).

The **566,892** compiler-source selection passed all **884 dispatch checks** and **14,022 public comparisons** on the same Linux executable. [Public suite and executable checksums](evidence/ffi-physical-public-566892-6365e3945367be68.json).

The multicall executable with **566,892 selected raw-pointer occurrences** passed **18,614** canonical comparisons across 25 packages. [All selected archive inputs, executable and command receipts](evidence/ffi-physical-566892-6365e3945367be68.json).

The multicall ELF with **564,710** raw-pointer occurrences in its compiler sources passed **884 dispatch checks, 14,022 public comparisons and 18,614 canonical comparisons**. The new selection reproduced the same physical archive bytes. [Executable, archive gains and complete public results](evidence/compatible-physical-public-564710-6365e3945367.json).

GNU `last_component` and `base_len` now have a Linux byte-slice implementation. Two compiler-source replays identified the same **34 archives across nine releases**, including all 26 Inetutils engines. Each pair replaces eight raw dereferences and eight pointer-offset calls. The projected reduction is **102 raw-pointer type occurrences**. The C entry points still accept NUL-terminated paths and return an offset into the caller’s buffer or its effective length. [Per-archive source fingerprints](evidence/gnulib-basename-source.json).

The current compiler sources for ss passed the canonical device-group, route-table and protodown lookup suites after a cold build. This batch removes 1,716 further raw-pointer type occurrences and the grouped source census is **526,210**. [Compiler and archive test receipts](evidence/cascaded-source-526210.json).

The glibc 2.44 static executable completed its public suite with **11,760 passes in 11,762 recorded comparisons**. 5 of 38 batches reported failures. The dispatcher passed 884 checks. [Complete totals, affected batches and executable identity](evidence/static-glibc-four-public.json).

The GNU Inetutils TFTP client and server both completed their cold Linux builds with the scoped socket helper. Independent replays matched both compiler inputs and both archive hashes. The 19-archive Inetutils group continues through the remaining builds and command checks. [TFTP compiler and archive hashes](evidence/inetutils-tftp-scoped-archives.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,160** across 499 names, down **6**. [Per-archive reductions and the tested executable](evidence/grouped-public-646160.json).

The 499-name compiler selection now contains **527,926 raw-pointer occurrences**. Another 1 cold archives account for 8 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-527926.json).

GNU `uptime` on an empty utmp file still differs from the public GNU command under `fr_FR` and `ja_JP.EUC-JP` in both static builds. Linking the original GNU command and its dispatcher’s two `prctl` calls reproduced each static Rustbox diagnostic in all five tested locales. The same GNU objects linked dynamically reproduced the public GNU executable in all five. Run `tests/static-link-bindings/uptime.py --help` for the comparison inputs. [All 45 observations and input hashes](evidence/static-uptime-link-modes.json).

GNU parser replacements can resume on a newer compiler selection with `python3 scripts/qualify_getopt_permutation.py rebase --help`. Gawk reused its completed archive. For GNU hostname and TFTP, applying the three transformations together or splitting them after either intermediate stage produced identical compiler inputs. A changed helper hash was rejected in both archives. [Source replays](evidence/gnulib-parser-rebase-replay.json).

Combining qualified private functions and Linux layouts brought the compiler-source census to **527,934**. [Per-archive gains](evidence/cascaded-source-527934.json).

The combined GNU tar, Flex, Kmod, Shadow and LZ4 archives passed **332** canonical multicall comparisons. [Per-archive transformations, ELF and command hashes](evidence/private-package-socket-multicall.json).

The independently reproduced glibc 2.44 static multicall passed all **1,680** GNU Coreutils comparisons for the four substituted archives. Both canonical compilers and both public dispatch modes were checked. [Per-batch counts and executable identity](evidence/static-glibc-four-coreutils-commands.json).

Cold E2fsprogs archives with bounded directory walks and shared layouts removed **341** more pointer type occurrences. The full compiler count is **530,024** across 499 names. [Archive and compiler-source receipts](evidence/cascaded-source-530024.json).

The bounded directory walkers in badblocks, e2freefrag, e2fsck, e2image passed **168** canonical comparisons. [Compiler inputs, executable and results](evidence/e2fsprogs-dirent-tail-multicall-67f3257e1152e001.json).

The first pointer-reduced static Coreutils trial reproduced the static control byte for byte, then linked four archives carrying the bounded option and help implementations. Its ELF passed **1,680** canonical GNU comparisons with **40** targeted checksum/ACL checks and **34** isolated-root checks. [Exact inputs, executables and comparisons](evidence/static-coreutils-bounded-options-four.json).

The generated TFTP client and server modules declare a static named `current`. Rust rejected the socket iterator’s parameter of the same name. The generator now gives that parameter a distinct name in the two affected modules. The resulting helper matched glibc in **495,900** length comparisons plus eight received-header comparisons across four compiler pairs, repeated under Memcheck. Replaying the interrupted 19-archive plan recovered **14 completed archives** by their exact compiler and archive hashes. [Affected modules and retained archives](evidence/inetutils-tftp-cmsg-scope.json) · [glibc comparisons](evidence/ffi-cmsg-static-parameter-oracle.json).

The grouped Inetutils checker can share a test run across archives whose complete parser lookup has identical x86-64 machine code and no relocations. It first verified each symbol’s size, start address and bytes in the FTP, ping6 and telnet control archives. All three contained the same 56-byte function. That code matched GNU in **166,466 comparisons**, repeated under Memcheck. The grouped replacement build checks every new archive and runs the fixture for each distinct code sequence. [Control archive members and tested code hashes](evidence/inetutils-argp-input-compiled-controls.json).

GNU Inetutils now has a bounded Rust lookup for a parser group’s input. It searches the array GNU initializes and returns the first matching group’s input, including a null input. Across both Rust and both C toolchains it matched **665,864** upstream comparisons, repeated under Memcheck. The cases cover duplicate parser keys, null inputs, misses, and empty ranges. Two identical compiler-source replays project **78 fewer raw-pointer type occurrences across 26 archives**. The lookup joins the getopt rotation and help-column changes in one cold build per Inetutils engine. [Compiler-source changes](evidence/inetutils-argp-input-source.json) · [GNU compiler and Memcheck results](evidence/inetutils-argp-input-oracle.json).

On the earlier glibc 2.39 static build with the corrected GNU support archive, all **270 GNU install comparisons** passed, and `mkfs.cramfs` also matched upstream. That build finished all 38 public batches with **13,286 passes in 13,312 recorded cases**. Seven batches failed. The `uptime` harness stopped on a diagnostic mismatch before writing its case count. The other six batches recorded 26 failures. These counts belong to ELF `c9a735e0`. [Batch results and affected applets](evidence/static-coreutils-four-public.json).

The repository linker reproduced the glibc 2.44 multicall **byte for byte** from the pinned package files and four selected Rust archives. Its 12 glibc inputs matched the original link map, and all **884 dispatch checks** passed on this executable. Use `scripts/link_static_glibc_variant.py --help` for the GNU input, previous static selection and alternate provider arguments. [Independent link hashes, dispatch and archive identities](evidence/static-glibc-multicall-reproduction.json).

The same four pointer-reduced Coreutils archives were relinked with glibc 2.44. The **61,426,272-byte** unstripped multicall has no ELF interpreter or direct shared-library dependencies. On two locales and both dispatch modes, the earlier static build matched **4 of 28** util-linux text cases. The new build matched **all 28**. The change restored the expected output from `col`, `colcrt`, `colrm`, `line`, `rev` and `ul`. Both builds passed the `column -t` cases. The new build also passed **34** isolated-root and **40** checksum/ACL checks. Full public qualification is in progress. [Canonical output bytes, archive hashes and static link map inputs](evidence/static-glibc-text-applets.json).

The alternate x86-64 static link uses 23 pinned glibc files and 40 GNU binutils executables and runtime files. Run `python3 scripts/prepare_static_glibc_sysroot.py export-image BUNDLE` to copy them from the local Arch image, then run the script’s `prepare BUNDLE STAGE` command on Linux to generate compiler flags. Both compilers reproduced all **48** credential-free Kerberos client comparisons with these inputs. The test checks each compiler’s link map for the resolver, libc, startup objects and other system archives. Reproduce it with `python3 tests/static-link-bindings/gss.py BUILD --providers KERBEROS --sysroot-bundle BUNDLE`. [Package file hashes](evidence/static-glibc-sysroot-inputs.json) · [GCC and Clang comparisons](evidence/static-glibc-sysroot-gss.json).

A standalone C program reading and writing wide characters failed with the Ubuntu build image’s static glibc 2.39 in both `C` and `C.UTF-8`. The same source passed with Debian glibc 2.36 and Arch glibc 2.44, including a C-locale run in an empty root. With Arch binutils 2.47 and Rustbox’s libc symbol renaming applied, GCC and Clang passed ten additional stream and GNU option-parsing comparisons. Run `python3 tests/static-link-bindings/wide/compare.py wide.json` as root in the Linux test container to check its default libc. The full static multicall has its own qualification. [Fixture, compiler results and provider hashes](evidence/static-glibc-wide-compatibility.json).

The initial static trial passed 884 dispatch checks. Eight of its 38 public command batches failed. Two Coreutils batches stopped at an `uptime` diagnostic mismatch and an aborted `install` copy. The six affected util-linux batches recorded 27 failed cases. The available reports contain 13,015 passes from 13,042 recorded cases. This result belongs to the initial static ELF with the original GNU support library. The corrected four-archive static executable has a separate public report. [Affected applets, reports and ELF identity](evidence/static-initial-public-regressions.json).

GNU Inetutils validates six help-format columns by reading integers at byte offsets. Its Rust replacement borrows the caller’s initialized settings and compares the six named fields in GNU’s diagnostic order. Across 26 compiler-selected copies, this projects **182 fewer raw-pointer type occurrences**. The first-error name and settings after success or rejection matched GNU in **34,992 comparisons**, repeated under Memcheck. Three public commands matched all **108** formatting checks on the static control. The Inetutils build combines the column and argument-permutation changes in one archive build per engine. [Compiler-source replay](evidence/inetutils-help-columns-source.json) · [State and diagnostic checks](evidence/inetutils-help-columns-oracle.json) · [Public reference cases](evidence/inetutils-help-column-command-control.json).

The 499-name compiler selection now contains **530,365 raw-pointer occurrences**. Another 2 cold archives account for 96 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-530365.json).

The IPRoute2 archives for nstat, rtacct, vdpa removed **1,532** pointer types in private functions discarded by the linker. Their grouped executable passed **288** canonical comparisons and the routing-table checks. [Archive, executable and command hashes](evidence/iproute2-private-exports-nstat-rtacct-vdpa.json).

The owned IPRoute2 archives for dcb, devlink, genl passed their canonical routing comparisons. Their combined compiler changes removed 288 further raw-pointer occurrences. [Archive and executable checks](evidence/cascaded-source-530461.json).

The static relinker reproduced the 61,232,152-byte production control byte for byte and linked four Coreutils archives containing bounded help and option handling. The candidate is 61,236,344 bytes unstripped. ELF inspection found no interpreter or direct shared-library dependencies. Reproduce it with `python3 scripts/link_static_pointer_selection.py CONTROL LINKER_LOG TESTED_DYNAMIC_GROUP PROVIDERS KERBEROS ABI OUTPUT` in the Linux build environment. The command verifies both sides against the selected archive hashes. [Inputs and both static ELF hashes](evidence/static-coreutils-bounded-options-link.json).

All three canonical GNU option-permutation implementations matched the Rust rotation in **1,886,592 comparisons**, repeated under Memcheck. The Gawk oracle uses its standalone parser layout, which has an extra POSIX-mode field. The production-namespace static control passed **112** public command comparisons across tar, Gawk and Inetutils with interleaved operands, the option terminator and POSIX mode. Run `scripts/test_gnulib_getopt_exchange.py OUTPUT --package PACKAGE` for a function oracle and `scripts/qualify_getopt_permutation.py group` for the 28-archive qualification. [Canonical comparisons](evidence/gnulib-getopt-exchange-oracles.json) · [Command cases](evidence/gnulib-getopt-permutation-control.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,166** across 499 names, down **86**. [Per-archive reductions and the tested executable](evidence/grouped-public-646166.json).

The current compiler sources for dpll, genl, ifstat, lnstat, vdpa passed the canonical device-group, route-table and protodown lookup suites after a cold build. This batch removes 3,145 further raw-pointer type occurrences and the grouped source census is **530,749**. [Compiler and archive test receipts](evidence/cascaded-source-530749.json).

Two compiler-source replays found the GNU option-permutation loop in 26 Inetutils archives, GNU tar and Gawk. A bounded Rust slice rotation preserves the order of both adjacent argument groups. Across the 28 copies it removes 54 raw-pointer type occurrences, 420 explicit dereference expressions and 196 pointer-offset calls. The C ABI still receives the argument vector and parser state through raw pointers. In the GNU Inetutils fixture, both Rust compilers matched both canonical C compilers on 628,864 comparisons, repeated under Memcheck, including aliases, null argument values and empty ranges. These are source projections pending multicall qualification. [Per-archive source changes](evidence/gnulib-getopt-exchange-source.json) · [GNU Inetutils comparisons](evidence/inetutils-getopt-exchange-oracle.json).

Fresh compiler diagnostics confirmed 13 unused private inline helpers in inetutils-2.8. Removing them reduced the selected source count by **21** to **533,894** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-533894.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,252** across 499 names, down **17**. [Per-archive reductions and the tested executable](evidence/grouped-public-646252.json).

The static production control matched GCC- and Clang-built GNU Coreutils on **40 checksum and ACL-preserving copy comparisons**. Both dispatch modes produced the same CRC and CRC32B bytes and preserved the contents, mode and extended ACL of the copied file. The earlier static trial passed the same 40 comparisons. [Canonical identities, checksum bytes and ACL results](evidence/static-coreutils-crc-and-acl.json)

The static control now uses Rustbox’s production GNU support archive at **all 24 occurrences** in the linker command. Replaying the two binutils transformations on the canonical archive reproduced the installed bytes, including the private CRC32 name and ten ACL imports. The resulting ELF is **61,232,152 bytes unstripped** and **37,482,128 bytes stripped** (35.75 MiB). Both passed 34 isolated-root checks with no interpreter or direct shared-library dependencies. [Stripped ELF and loadable segment hashes](evidence/static-multicall-production-stripped.json). The earlier 35.73 MiB stripped measurement refers to the initial static trial, which linked the original GNU support archive. Add `--production-coreutils` to `scripts/probe_multicall_static_link.py` when reproducing this control. [Archive reconstruction, executable and root comparisons](evidence/static-multicall-production-coreutils.json)

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,269** across 499 names, down **20**. [Per-archive reductions and the tested executable](evidence/grouped-public-646269.json).

The 499-name compiler selection now contains **533,915 raw-pointer occurrences**. Another 1 cold archives account for 24 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-533915.json).

The util-linux 100-name and 55-name waves include the C-locale byte comparators in their archive builds. Both original functions advance two raw cursors. The replacements read corresponding bytes by index and stop at the first difference, NUL or length limit. The two C input pointers remain at each ABI boundary. Two source replays agreed on 32 functions in ten archives, **128 fewer raw-pointer type occurrences**, split 64 and 64 between the waves. These are source projections pending the package links. GCC and Clang matched the exact signed return values on every byte pair, and guard-page cases exercised both early exits and equal pointers. Four C/Rust compiler pairs passed **1,837,572 comparisons** and repeated them under Memcheck. [Canonical results](evidence/util-linux-ascii-case-oracle.json) · [Compiler sources](evidence/util-linux-ascii-case-ranked.json) · [Per-wave recipes](evidence/util-linux-ascii-case-waves.json)

Run `python3 scripts/test_util_linux_ascii_case.py OUTPUT` in the Linux build image and `python3 scripts/util_linux_ascii_case.py CONTROL SELECTION OUTPUT` to reproduce the source ranking. The package-wave builder combines eligible case and option transformations on the same source before compiling each archive.

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,289** across 499 names, down **24**. [Per-archive reductions and the tested executable](evidence/grouped-public-646289.json).

Removing package-private unused functions and layouts brought the compiler-source census to **533,939** raw-pointer occurrences. [Complete selection and archive gains](evidence/cascaded-source-533939.json).

Rustc identified unused C declarations in 4 selected archives. The linked candidate passed **266** canonical command comparisons. [Archive-specific diagnostics, executable and command hashes](evidence/selected-foreign-declarations-ec6040fcda209183.json).

The private-export and unused-layout changes for LZ4, Shadow and Zstd passed **246** canonical multicall comparisons. [Compiler and command evidence](evidence/package-private-exports-multicall.json).

The 499-name compiler selection now contains **534,672 raw-pointer occurrences**. Another 1 cold archives account for 257 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-534672.json).

GNU strip reduced the static control executable from **61,219,808** to **37,469,840 bytes** (35.73 MiB). All four loadable segments retained their addresses, permissions and contents apart from the ELF section-table header fields. The stripped file passed the same 34 command comparisons inside an isolated root. [ELF sizes, segment hashes and results](evidence/static-multicall-stripped-root.json)

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,313** across 499 names, down **25**. [Per-archive reductions and the tested executable](evidence/grouped-public-646313.json).

The first fully static Linux multicall trial is **61,219,808 bytes** and passed **34** isolated-root command checks across 16 applets. Readelf found no interpreter or direct shared-library dependencies. Both compilers matched the **48** canonical GSS cases. The complete 499-name suite remains pending on this ELF. [Archive hashes, executable and isolated-root tests](evidence/static-multicall-gss-root-smoke.json).

E2fsprogs 1.47.4’s ext4 directory-index reader now calculates bounded byte offsets. The C ABI adapter still reads the supplied block and returns the upstream pointer when requested. Two independent compiler-source replays found the same nine raw-pointer type occurrences removed per engine, **117 across 13 engines**. The rolling census awaits the grouped rebuild. GCC and Clang agreed with the Rust reader on 22,400 cases per C/Rust compiler pair, **89,600 comparisons** across four pairs, all repeated under Memcheck. The multicall control also matched canonical e2fsck and debugfs on a 1,200-entry indexed directory in both dispatch modes. [Source replay](evidence/e2fsprogs-dx-countlimit-source.json) · [Function comparisons](evidence/e2fsprogs-dx-countlimit-oracle.json) · [Control image comparisons](evidence/e2fsprogs-dx-countlimit-control-images.json)

Reproduce the function comparisons with `scripts/test_e2fs_dirent_tail.py OUTPUT --dx-countlimit` in the E2fsprogs oracle environment. Use `scripts/qualify_e2fs_dirent_tail.py rank CONTROL SELECTION OUTPUT --dx-countlimit` to replay the sources and `dx-cold CONTROL PARENT_ARCHIVE_DIRECTORY STORE` to build on a verified archive. After linking the group, run `scripts/test_e2fs_dx_images.py CONTROL --group GROUP OUTPUT` against its executable.

The 499-name compiler selection now contains **534,929 raw-pointer occurrences**. Another 1 cold archives account for 79 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-534929.json).

The Linux link cache audit found one incorrect object among 207. The mismatched util-linux archive caused the 549,566-source link to fail qualification. Rustbox restored its 23,661,504 bytes from the pinned host archive and rechecked all 184 cache inputs needed by that link. Both the host and Linux volume mounts now reproduce the selected compiler hash. [Cache audit, rejected link and restored reads](evidence/grouped-archive-cache-recovery.json).

The 499-name compiler selection now contains **535,008 raw-pointer occurrences**. Another 2 cold archives account for 173 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-535008.json).

The File, GNU Findutils, Gawk and sed source replays together remove **576** pointer occurrences relative to their selected parents. Of those, 24 come from bounding socket-message traversal. Existing Procps-ng cleanup had already removed its matching helper. The four cold archive builds and their grouped executable checks are pending. [Per-package source hashes, pass counts and glibc oracle](evidence/socket-helpers-four-package-replay.json).

Compiler-checked C strings and their selected declaration passes removed **321 further raw-pointer type occurrences** across coreutils-9.12. The grouped source census is **535,181**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-535181.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **646,338** across 499 names, down **28**. [Per-archive reductions and the tested executable](evidence/grouped-public-646338.json).

Libcurl's six verified passes brought the 499-name compiler-source count to **535,502**. [Replayed compiler selection](evidence/cascaded-source-535502.json).

The DPLL, generic netlink and route monitor archives each passed five group-name profiles and seven routing-table profiles under Memcheck. Their checksum-verified reports also cover ancillary socket messages, attribute readers and protocol-down reasons. These are archive-level checks. [Engine, compiler-source and canonical evidence](evidence/iproute2-three-archive-checks.json).

The six GNU Coreutils archives passed **11,500** canonical command comparisons. All 51 public applets with a directly compiled formatter also passed **1,632** terminal help comparisons. [Archives, canonical commands and exact executable](evidence/coreutils-option-bounds-multicall-e58f37537070e99a.json).

The six util-linux archives passed **690** canonical command comparisons. [Archives, canonical commands and exact executable](evidence/util-linux-exclusive-options-multicall-e8ae5b18fcc62279.json).

Replaying four compiler inputs removed **1,308** raw-pointer occurrences from Shadow, **280** from LZ4, **23** from Flex and **41** from Kmod relative to each immediate parent. In Kmod, 12 came from bounding traversal of ancillary socket messages. The other 29 came from shared types. The archive and executable checks for this batch are pending. [Per-pass counts, compiler hashes and tested linker maps](evidence/private-package-socket-source-replay.json).

The libcurl archive with six combined passes removed **7,548** raw-pointer occurrences relative to its compiler parent. Its multicall ELF passed **24** canonical curl command comparisons. [Archive, ABI and command checks](evidence/curl-linked-form-layouts.json).

The 499-name compiler selection now contains **543,050 raw-pointer occurrences**. Another 1 cold archives account for 1,325 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-543050.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **646,366** across 499 names, down **127**. [Per-archive reductions and the tested executable](evidence/grouped-public-646366.json).

The 499-name compiler selection now contains **544,375 raw-pointer occurrences**. Another 2 cold archives account for 188 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-544375.json).

The exact archive bytes in the publicly tested multicall matched 4 additional cold archive builds. The compiler-source count is **646,493** across 499 names, down **373**. [Per-archive reductions and the tested executable](evidence/grouped-public-646493.json).

The 499-name compiler selection now contains **544,563 raw-pointer occurrences**. Another 2 cold archives account for 138 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-544563.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **646,866** across 499 names, down **140**. [Per-archive reductions and the tested executable](evidence/grouped-public-646866.json).

The 499-name compiler selection now contains **544,701 raw-pointer occurrences**. Another 6 cold archives account for 450 fewer occurrences with identical archive bytes and preserved bounded implementations. [Source and archive hashes](evidence/cascaded-source-544701.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **647,006** across 499 names, down **72**. [Per-archive reductions and the tested executable](evidence/grouped-public-647006.json).

Rustc identified unused C declarations in 5 selected archives. The linked candidate passed **558** canonical command comparisons. [Archive-specific diagnostics, executable and command hashes](evidence/selected-foreign-declarations-7320a737ff639987.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **647,078** across 499 names, down **150**. [Per-archive reductions and the tested executable](evidence/grouped-public-647078.json).

Compiler-checked C strings and their selected declaration passes removed **3,056 further raw-pointer type occurrences** across coreutils-9.12, e2fsprogs-1.47.4, util-linux-2.42.4, xz-5.8.4. The grouped source census is **545,151**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-545151.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **647,228** across 499 names, down **151**. [Per-archive reductions and the tested executable](evidence/grouped-public-647228.json).

The combined compiler selection now includes **548,207 raw-pointer occurrences** after merging 19 byte-identical archive reductions with the newer physical inputs. [Exact source gains and preserved archive hashes](evidence/cascaded-source-548207.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **647,379** across 499 names, down **150**. [Per-archive reductions and the tested executable](evidence/grouped-public-647379.json).

Removing compiler-confirmed unused foreign declarations reduced the complete 499-name compiler-source selection by **152** to **549,388**. [Exact inputs and per-archive reductions](evidence/cascaded-source-549388.json).

Rustc identified unused C declarations in 4 selected archives. The linked candidate passed **34** canonical command comparisons. [Archive-specific diagnostics, executable and command hashes](evidence/selected-foreign-declarations-3f417ff9c3f3cc5d.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **647,529** across 499 names, down **169**. [Per-archive reductions and the tested executable](evidence/grouped-public-647529.json).

E2fsprogs ACL archive changes brought the selected compiler sources to **549,540** raw-pointer occurrences. [Exact per-archive gains](evidence/cascaded-source-549540.json).

Replaying 23 more byte-identical archives lowered the 499-name compiler-source census from **549,566 to 548,233**. All earlier FFI pass results on the replaced archives are preserved. The physical link uses the same archive bytes. [Source gains and hashes](evidence/identical-source-548233.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **647,698** across 499 names, down **179**. [Per-archive reductions and the tested executable](evidence/grouped-public-647698.json).

The bounded ACL converters in debugfs passed **168** canonical multicall comparisons. [Compiler, executable and ACL evidence](evidence/e2fsprogs-acl-bytes-690656e1c1513c6.json).

The exact archive bytes in the publicly tested multicall matched 3 additional cold archive builds. The compiler-source count is **647,877** across 499 names, down **356**. [Per-archive reductions and the tested executable](evidence/grouped-public-647877.json).

The E2fsprogs xattr reader now checks record widths and byte offsets during its two attribute-header walks. In each of 13 compiler inputs the reader drops from 28 to 18 raw-pointer types and from 64 to 58 unary dereferences. Two pointer additions locate the checked headers, and the C boundary still reads a four-byte header there. The first walk matched **575,124** upstream C cases across two Rust toolchains and both C compilers, also under Memcheck. Two control runs reproduced all 56 payload and four ext4 image comparisons. The 130-type source change is awaiting grouped executable qualification. [Source, canonical loops and filesystem controls](evidence/e2fsprogs-xattr-entry-walk.json).

The exact archive bytes in the publicly tested multicall matched 2 additional cold archive builds. The compiler-source count is **648,233** across 499 names, down **165**. [Per-archive reductions and the tested executable](evidence/grouped-public-648233.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,398** across 499 names, down **69**. [Per-archive reductions and the tested executable](evidence/grouped-public-648398.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,467** across 499 names, down **153**. [Per-archive reductions and the tested executable](evidence/grouped-public-648467.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,620** across 499 names, down **132**. [Per-archive reductions and the tested executable](evidence/grouped-public-648620.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,752** across 499 names, down **50**. [Per-archive reductions and the tested executable](evidence/grouped-public-648752.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,802** across 499 names, down **73**. [Per-archive reductions and the tested executable](evidence/grouped-public-648802.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,875** across 499 names, down **48**. [Per-archive reductions and the tested executable](evidence/grouped-public-648875.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **648,923** across 499 names, down **164**. [Per-archive reductions and the tested executable](evidence/grouped-public-648923.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **649,087** across 499 names, down **12**. [Per-archive reductions and the tested executable](evidence/grouped-public-649087.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **649,099** across 499 names, down **2**. [Per-archive reductions and the tested executable](evidence/grouped-public-649099.json).

The IPRoute2 archives for bridge, rdma, tipc removed **1,481** pointer types in private functions discarded by the linker. Their grouped executable passed **288** canonical comparisons and the routing-table checks. [Archive, executable and command hashes](evidence/iproute2-private-exports-bridge-rdma-tipc.json).

The public `ss` source and destination filters passed **352 command checks** on the fully tested control executable. The fixture captures established IPv4 and IPv6 loopback connections and selects the userspace TCP-table reader so the socket matcher runs inside `ss`. Both multicall dispatch forms and both canonical compiler builds passed all 88 queries. Grouped links containing the bounded `ss` matcher repeat these checks. [Executable and socket filter results](evidence/iproute2-ss-prefix-public-control.json).

The public `ip address show dev lo to PREFIX` filter passed **336 comparisons** on the fully tested multicall. The 84 queries cover IPv4 and IPv6 addresses that fall inside and outside prefixes, including complete 32-bit word boundaries. Both multicall dispatch forms matched the GCC and Clang oracles. Grouped links that select the new `ip` matcher repeat this suite. [Control executable and filter results](evidence/iproute2-prefix-public-control.json).

Ten of the 14 prefix-bearing engines on the **524,568** selection have matching compiled archives, completed per-engine command checks and **58,940** Memcheck cases. These include the revised `ss` archive, which keeps 1,826 prior removals and adds six from the bounded matcher. The other four engines are `genl`, `ifstat`, `lnstat` and `netshaper`. Running `check_iproute2_prefix_inputs.py reuse PREVIOUS_REPORT CURRENT_REPORT RANKING SOURCE DESTINATION` without engine names collects every completed archive with matching compiler inputs. Repeating it as other engines finish reuses their verified receipts. [Per-engine archives and checks](evidence/iproute2-prefix-qualified-524568.json).

The revised `dcb`, `devlink`, `dpll` and `ss` archives on the 524,568 source selection passed **23,576 prefix read-boundary cases** under Memcheck. Each archive has different compiler-source bytes from its counterpart in the original 15-engine group. [Updated archive and test-executable hashes](evidence/iproute2-prefix-revised-read-bounds-524568.json).

When a newer compiler census changes a routing archive, use `python3 scripts/advance_iproute2_prefix_inputs.py CONTROL PREVIOUS CURRENT CENSUS RANKING INPUTS OUTPUT` to replay the changed engines. On the 548,233 to 530,365 transition this reproduced both files from a full rerun byte for byte, including the removal of an unused matcher in `vdpa`. On the 524,568 selection, thirteen ranked engines could reuse their compiler inputs. Only `ss` needed a fresh replay after its private-export cleanup. The independent build recipe reproduced the same revised `ss` sources with six further projected removals. [Ranked inputs](evidence/iproute2-prefix-match-ranked-524568.json) · [Whole-archive source hashes](evidence/iproute2-prefix-compiler-inputs-524568.json) · [Independent ss replay](evidence/iproute2-prefix-ss-source-524568.json).

A full replay of the **530,365** source selection found the prefix matcher in 14 routing engines. The newer `vdpa` archive had already dropped its unused `inet_addr_match` function. Seven engines retain the exact compiler inputs from the 15-engine batch. Independent build recipes for each of the seven changed engines reproduced the updated source hashes and **580 prospective removals**. The seven reusable inputs account for another 2,194 projected occurrences. The revised builds run separately while the original 15-engine qualification continues. [Compiler inputs](evidence/iproute2-prefix-compiler-inputs-530365.json) · [Ranked engines](evidence/iproute2-prefix-match-ranked-530365.json) · [Changed engines and source replays](evidence/iproute2-prefix-changes-530365.json).

All **15 routing engines** completed their individual canonical tests, including `tc`. Their 15 compiled archives passed **88,410 Memcheck cases** in the prefix read-boundary matrix. Every archive and source hash matched the combined link selection. The first combined link stopped on a control hash mismatch. Restoring the GNU awk archive reproduced the pinned control executable byte for byte. With that archive mounted read-only, all 15 routing archives linked into a **24,995,504-byte stripped executable** (42,498,824 bytes unstripped). The executable passed 144 canonical cases per compiler, plus 336 public `ip` prefix checks and 352 public `ss` prefix checks. [Candidate ELF, link map and archive hashes](evidence/iproute2-prefix-batch-linked.json). [GNU awk recovery](evidence/reproduced-gawk-link-input.json). Run `scripts/check_iproute2_prefix_inputs.py progress REPORT RANKING ENGINES` to verify the available results. Use `compare PREVIOUS_REPORT CURRENT_REPORT` to identify engines whose builds carry forward or need rebuilding after a source selection changes. [Per-engine checks and archive hashes](evidence/iproute2-prefix-batch-progress.json).

The compiled `ip` engine passed its device-group, route-table and protodown comparisons. Its socket layouts also matched the Linux ABI checks. A long-running verifier previously stopped while importing archive build code after the comparisons finished. The layout check now loads that code only for archive builds and selection, and the resumed run verified the original archive and completed test files. [Engine qualification](evidence/iproute2-prefix-ip-qualified.json).

The compiled `arpd`, `dcb`, `ip` and `ss` archives passed **23,576 prefix read-boundary cases** under Memcheck, 5,894 per archive. The case matrix covers prefix lengths from 0 through 2,048 bits. Each test executable links the actual archive from the 15-engine batch. The combined multicall and its public command checks are pending. [Archive and test-executable hashes](evidence/iproute2-prefix-four-archive-read-bounds.json).

The 15-engine IPRoute2 batch now uses the **548,233** source selection. Ten engines have identical projected compiler inputs across both selections. Five unstarted engines retain a further **65** earlier declaration removals across `netshaper`, `nstat`, `rtacct`, `rtmon` and `vdpa`. Their independently replayed build recipes matched every projected module digest. The batch still projects **3,318** additional removals. The completed `arpd` archive carries forward with its canonical group, route and protodown tests. Use `--engines` to divide the ranked build among workers and `check_iproute2_prefix_inputs.py reuse` to carry a qualified engine between source selections after its compiler inputs and archive hashes match. [Source projections](evidence/iproute2-prefix-compiler-inputs-548233.json) · [Full ranking](evidence/iproute2-prefix-match-ranked-548233.json) · [Preserved changes and arpd checks](evidence/iproute2-prefix-advance-548233.json).

To verify the complete routing batch in one executable, run `python3 scripts/qualify_iproute2_prefix_batch.py CONTROL PREVIOUS LINK_LOG INPUTS RANKING ENGINES OUTPUT`. Supply the physical baseline selection as `PREVIOUS` and the compiler-source report as `INPUTS`. The driver checks every ranked archive, reuses matching read-boundary tests, links the group and checks the canonical command results against the executable hash. Once every ranked archive is compiled, `--prepare-link` runs the combined link and multicall tests while independent engine comparisons finish. The normal invocation reuses that output under the same lock and writes the final batch receipt after verifying each engine. It verifies the saved route and device-group test files for every engine and the protodown tests for engines that use that lookup. It records the archive, source and test hashes in `OUTPUT/batch.json`.

Add `--prepare-only` to the ranked IPRoute2 build command to run a compiler alongside canonical command tests. It skips occupied engine locks, replays each available cold archive against its compiler inputs, and leaves command qualification to the regular runner. It starts with `ss`, then prioritizes the other engines that gain owned route tables. Both runners use the same archive directory and feed one combined link.

Five of the 15 prefix-matcher archives can reuse compiler diagnostics from an earlier cold build. Replaying those diagnostics produced byte-identical compiler source files for `arpd`, `dcb`, `devlink`, `ip` and `tc` compared with independently applying the matcher to their pinned inputs. A stale input hash was rejected. Each changed archive still gets a cold build and canonical checks. The batch runner accepts `--jobs` for concurrent engine builds before its single multicall link. [Compiler input hashes](evidence/iproute2-prefix-diagnostic-replay.json) · [Replay check](tests/iproute2-prefix-diagnostic-replay.py).

The first cold archive, `arpd`, passed **5,894 Memcheck cases** with the bounded matcher compiled into the engine. Use `check-built REPORT RANKING ENGINES` in the same verifier to test available archives while canonical command comparisons run. The final batch check reuses results when the archive, fixture, canonical header, helper and test driver hashes match. [Cold archive and test executable](evidence/iproute2-prefix-arpd-read-bounds.json).

The IPRoute2 prefix matcher passed **11,788 Memcheck cases** across both Rust toolchains. At each prefix length from 0 through 2,048 bits, the fixture marks only the bytes needed for the comparison as readable. Two raw C ABI parameters remain. Across 418 compiler modules in 15 engines, two independent source replays agreed on **3,318 prospective removals** relative to the 549,566 selection. The matcher accounts for 90 and the owned route and device-group tables account for 3,228 across six additional engines. Run `scripts/check_iproute2_prefix_inputs.py preview CONTROL SELECTION RANKING` to reproduce the source report. After the cold builds, use `check REPORT RANKING ENGINES --memcheck-output FILE` to check the exact archive inputs. [Memcheck results](evidence/iproute2-prefix-read-bounds.json) · [Compiler inputs and per-engine gains](evidence/iproute2-prefix-compiler-inputs.json).

IPRoute2's bounded network prefix matcher passed **106,400 comparisons** against GCC and Clang across two Rust toolchains, with four Memcheck runs. Tests cover every prefix length from 0 through 2,048 bits and preserve the distinct return values for mismatches in complete and partial words. On the 549,566-occurrence compiler selection, 15 engines contain the original function. Replacing it removes six occurrences per engine, or **90** across the batch. These savings enter the totals as archives qualify. Reproduce the inventory with `scripts/rank_iproute2_prefix_matches.py CONTROL SELECTION`, then use `--build-ranked RANKING --output DIRECTORY` with the same inputs to build and check the engines. [Canonical comparisons](evidence/iproute2-prefix-match-oracle.json) · [Per-engine compiler inputs](evidence/iproute2-prefix-match-ranked.json).

Cold E2fsprogs archives with bounded directory walks and shared layouts removed **37** more pointer type occurrences. The full compiler count is **549,566** across 499 names. [Archive and compiler-source receipts](evidence/cascaded-source-549566.json).

Borrowed Inetutils option walks and compatible compiler passes removed **563** more pointer occurrences from the 499-name source selection, bringing it to **549,603**. [Compiler inputs and per-archive gains](evidence/cascaded-source-549603.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **649,101** across 499 names, down **3**. [Per-archive reductions and the tested executable](evidence/grouped-public-649101.json).

The bounded directory walkers in debugfs, e2fsck passed **168** canonical comparisons and 32 filesystem comparisons on checksummed ext4 directories. [Compiler inputs, executable and results](evidence/e2fsprogs-dirent-tail-multicall-d2b18ecd0ff46ec7.json).

Compiler-checked C strings and their selected declaration passes removed **2,044 further raw-pointer type occurrences** across grep-3.12, sed-4.10. The grouped source census is **550,166**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-550166.json).

The bounded GNU Inetutils option walks in ftp, ftpd, ifconfig, inetd, logger, ping6 passed **266** canonical comparisons and **48** narrow- and wide-margin usage comparisons in the linked multicall executable. [Archive, executable and command hashes](evidence/inetutils-argp-usage-multicall-f336600237ae9a9d.json).

The exact archive bytes in the publicly tested multicall matched 7 additional cold archive builds. The compiler-source count is **649,104** across 499 names, down **291**. [Per-archive reductions and the tested executable](evidence/grouped-public-649104.json).

The current compiler sources for bridge, dcb, devlink, rdma, tipc passed the canonical device-group, route-table and protodown lookup suites after a cold build. This batch removes 7,879 further raw-pointer type occurrences and the grouped source census is **552,210**. [Compiler and archive test receipts](evidence/cascaded-source-552210.json).

A second private-function scan found **75 functions with 236 raw-pointer occurrences** across bc, File, gzip, Kmod, XZ, Procps-ng and Flex. The seven candidates share one multicall link and use each package’s canonical command tests after cold compilation. The compiler census records reductions once verified. [bc, File, gzip, Kmod and XZ inventory](evidence/package-private-export-candidates-bc-file-gzip-kmod-xz.json) · [Procps-ng inventory](evidence/package-private-export-candidates-procps.json) · [Flex inventory](evidence/package-private-export-candidates-flex.json) · [Build and test driver](scripts/qualify_discarded_package_exports.py).

The seven-package audit now replays the compiler sources once for all three tested link maps. Its three rankings, three closed-function lists and three inventories match the independent runs byte for byte. Run `python3 scripts/rank_discarded_package_batch.py CONTROL SELECTION batches/private-exports-seven-schedule.json OUTPUT --nm LLVM_NM` with the saved links. [Nine output checksums](evidence/package-private-shared-census.json).

The private-function audit recognizes the exact translated archive and production linker namespace for 22 packages. It checks the selected compiler input, both symbol spellings in the executable and all callers before nominating a function. An archive becomes eligible for a new scan when its bytes appear in a tested link map. [Package registry](scripts/private_export_groups.py) · [Regression tests](tests/package-private-namespaces.py).

A tested multicall link map and the selected Rust sources identify **227** unused private functions across Zstd, LZ4 and Shadow. Their definitions contain **800** raw-pointer occurrences. Each candidate uses the package’s exact private-symbol list, has a discarded linker section and has no source callers outside the removal group. The build rechecks all function bodies and references before compiling. [Function-level evidence](evidence/package-private-export-candidates.json) · [Archive and linker checks](scripts/package_private_exports.py). Reproduce the inventory with `scripts/rank_discarded_c_exports.py` using the tested ELF, its compressed linker map, `--tested-group`, the three `--package` values, `--private-groups` and `--package-inventory`.

E2fsprogs ACL conversion now has a safe Rust byte-slice implementation for both the compact disk format and POSIX xattrs. Across four compiler combinations it matched **65,440** canonical C encode/decode cases and rejected **116** truncated inputs in separate Rust checks. All four profiles also passed Memcheck. Replaying the two wrappers on 13 engine sources removes 26 raw-pointer occurrences per engine, **338** in total. These removals await archive and multicall qualification. [Codec, C oracles and source counts](evidence/e2fsprogs-acl-codec.json).

Compiler-checked C strings and their selected declaration passes removed **2,485 further raw-pointer type occurrences** across diffutils-3.12, e2fsprogs-1.47.4. The grouped source census is **560,089**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-560089.json).

Removing compiler-confirmed unused foreign declarations reduced the complete 499-name compiler-source selection by **379** to **562,574**. [Exact inputs and per-archive reductions](evidence/cascaded-source-562574.json).

Removing compiler-confirmed unused foreign declarations reduced the complete 499-name compiler-source selection by **300** to **562,953**. [Exact inputs and per-archive reductions](evidence/cascaded-source-562953.json).

Rustc identified unused C declarations in 4 selected archives. The linked candidate passed **266** canonical command comparisons. [Archive-specific diagnostics, executable and command hashes](evidence/selected-foreign-declarations-e4050d22c81b8d13.json).

Bounded util-linux option groups and compatible compiler cleanups removed **134** raw-pointer occurrences across 6 cold archives. The selected source count is **563,253** for 499 names. [Per-archive formatting and layout totals](evidence/cascaded-source-563253.json).

The translated libcurl modules can share the public `curl_httppost` and `curl_slist` records. GCC and Clang each agreed with Rust on all 36 layout measurements in both supported module arrangements. C-allocated linked records also passed all 16 cross-language mutation checks. On the selected libcurl sources, sharing these records removes 702 pointer occurrences after earlier passes. [Reproduce the ABI check](tests/curl-form-layouts/check.py) · [Measured fields and compiler-source replay](evidence/curl-form-layout-abi.json).

Rustc identified unused C declarations in 3 selected archives. The linked candidate passed **746** canonical command comparisons. [Archive-specific diagnostics, executable and command hashes](evidence/selected-foreign-declarations-dbdcfc4c77f6fd7d.json).

LZ4 retained its 36 unused-layout removals and dropped 249 additional pointer occurrences after private helper removal. The original publicly tested archive bytes reproduced exactly. [Compiler sources and archive evidence](evidence/cascaded-source-563387.json).

Bounded GNU Coreutils help formatting and compatible compiler cleanups removed **293** raw-pointer occurrences across 6 cold archives. The selected source count is **563,636** for 499 names. [Per-archive formatting and layout totals](evidence/cascaded-source-563636.json).

The exact archive bytes in the publicly tested multicall matched 1 additional cold archive builds. The compiler-source count is **649,395** across 499 names, down **4**. [Per-archive reductions and the tested executable](evidence/grouped-public-649395.json).

For an IPRoute2 engine with owned routing tables, `scripts/qualify_iproute2_group_route_tables.py --foreign-declarations` runs rustc’s unused-declaration diagnostics after the other selected routing changes. The comparison records the final source fingerprint, exact declaration spans, and archive hash alongside the per-engine canonical tests. The native regression in `tests/current-foreign-declarations.py` checks source restoration and rejects a stale parent or a double-counted reduction.

Replaying 1 compiler-confirmed declaration builds on the matching source and archive bytes removed **110** more pointer occurrences. The combined source count is **563,929** for 499 names. [Compiler and archive checksums](evidence/cascaded-source-563929.json).

To check retained cold builds against a tested executable, pass `--retained RECEIPT_LIST COMPILER_SOURCES` to `scripts/recount_identical_ffi.py`. The list contains one local `pilot.json` path per line. The verifier matches both the full compiler-source fingerprint and archive SHA-256 before choosing the largest reduction per archive. It then replays the sources and checks every selected archive against the physical link. The first full scan verified 616 additional occurrences across 11 archives. [Per-archive gains and public tests](evidence/grouped-public-649399.json).

The exact archive bytes in the publicly tested multicall matched 11 additional cold archive builds. The compiler-source count is **649,399** across 499 names, down **616**. [Per-archive reductions and the tested executable](evidence/grouped-public-649399.json).

Removing 345 discarded, engine-private E2fsprogs functions eliminated 791 raw-pointer occurrences. With compatible compiler passes the verified source selection fell by **2,853 to 564,039** across 499 applet names. The separately linked E2fsprogs candidate passed 168 canonical command comparisons. [Archive, source and executable checks](evidence/cascaded-source-564039.json).

The exact archive bytes in the publicly tested multicall matched 1 additional declaration-cleanup build(s). The compiler-source count is **650,015** across 499 names, down **164**. [Per-archive reductions and the tested executable](evidence/grouped-public-650015.json).

Grouped Coreutils and util-linux control links can reuse the 11 read-only archives whose private symbols were renamed during the production build. A Linux replay reproduced the independent hashes for all 25 archives at 26 linker positions. Changed candidates still pass through the production symbol rewrite. [Control and input hashes](evidence/small-batch-installed-control.json).

Fresh compiler diagnostics confirmed 358 unused private inline helpers in e2fsprogs-1.47.4, flex-2.6.4, inetutils-2.8. Removing them reduced the selected source count by **1,073** to **566,892** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-566892.json).

On the selected Kmod sources, rustc identified 76 unused private C declarations with **154** pointer occurrences. The rebuilt archive matched its selected parent byte for byte. The independent XZ replay confirmed 60 declarations and **112** occurrences. [Compiler inputs and archive hashes for both packages](evidence/selected-foreign-declaration-archive-builds.json).

The XZ declaration cleanup removed **112** more pointer occurrences while reproducing the archive bytes, bringing the 499-name source count to **567,965**. [Exact sources and archive](evidence/cascaded-source-567965.json).

The exact archive bytes in the publicly tested multicall matched 1 additional declaration-cleanup build(s). The compiler-source count is **650,179** across 499 names, down **112**. [Per-archive reductions and the tested executable](evidence/grouped-public-650179.json).

Compiler-checked C strings and their selected declaration passes removed **3,058 further raw-pointer type occurrences** across inetutils-2.8, patch-2.8. The grouped source census is **568,077**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-568077.json).

E2fsprogs archives containing the bounded OS-name lookup passed **35,024 canonical C ABI comparisons**. Their combined source changes remove **82** additional raw-pointer occurrences, bringing the selected sources to **571,135** across 499 applet names. [Exact compiler sources and archive checks](evidence/cascaded-source-571135.json).

Eleven archives share their exact compiler inputs and control archive bytes with the earlier declaration-removal run. They cover 706 ranked occurrences. The `--adopt` option in `scripts/build_selected_foreign_declarations.py` checks both compiler histories and the resulting archive before reusing an existing build. Independent replay accepted the 128-occurrence `tipc` build and rejected the `gzip` build with different input sources. [Compiler-source and archive evidence](evidence/foreign-declaration-build-reuse.json).

Borrowed Inetutils option walks and compatible compiler passes removed **184** more pointer occurrences from the 499-name source selection, bringing it to **571,217**. [Compiler inputs and per-archive gains](evidence/cascaded-source-571217.json).

The bounded GNU Inetutils option walks in dnsdomainname, hostname passed **266** canonical comparisons and **16** narrow- and wide-margin usage comparisons in the linked multicall executable. [Archive, executable and command hashes](evidence/inetutils-argp-usage-multicall-e4050d22c81b8d13.json).

Including the byte-identical IPRoute2 `tipc` cleanup removed **128** further pointer occurrences from the selected compiler sources, bringing the count to **571,401** across 499 names. [Replayed sources and archive hash](evidence/cascaded-source-571401.json).

The linked util-linux option-group replacements passed **434** canonical command comparisons and **224** exact conflict and repeated-option comparisons. [Archive, executable and diagnostic hashes](evidence/util-linux-exclusive-options-multicall.json).

The IPRoute2 `tipc` archive reproduced the exact tested executable input after the compiler identified unused foreign declarations. Its 128 fewer pointer occurrences bring the 499-name public-tested executable’s compiler-source count to **650,291**. [Archive, executable and comparison evidence](evidence/grouped-public-650291.json).

To check unused foreign declarations after earlier source edits, run `scripts/batch_selected_foreign_declarations.py` with the release, compiler selection, ranking, archive store, results file and archive keys. The driver restores the selected compiler inputs before collecting rustc diagnostics and checks the complete cold archive against an independent source replay. For linked batches, `scripts/enroll_selected_foreign_declarations.py` verifies the selected archive bytes and canonical command receipt before recounting all 499 names.

A replay of the 574,911-occurrence compiler selection found **4,752** pointer occurrences in potentially unused private C declarations across **66 archives**. The scanner ranks candidates. Each removal requires fresh compiler diagnostics or a matching cold archive and source receipt. [Per-archive ranking](evidence/selected-foreign-declarations-ranked-574911.json).

Compiler-checked C strings and their selected declaration passes removed **3,382 further raw-pointer type occurrences** across e2fsprogs-1.47.4, util-linux-2.42.4. The grouped source census is **571,529**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-571529.json).

The multicall executable with bounded help formatting passed **1,680** canonical Coreutils comparisons plus **128** exact help-output comparisons covering terminal markup, plain output and both entry paths. [Executable, command and output hashes](evidence/coreutils-option-bounds-multicall.json).

On the same 26 Inetutils compiler inputs, applying the scheduled passes in build order gives **4,305** projected removals. The traversal contributes **1,482** after the earlier passes absorb two occurrences. Two independent source replays produced identical manifests, and the first two cold archives match their projected source hashes. [Per-engine sources, pass order and counts](evidence/inetutils-argp-usage-composed.json).

The linked Coreutils candidate for `factor`, `od`, `seq` and `sort` passed 1,680 package comparisons and all 128 exact help-output comparisons. The help driver stages and hashes the executable on the local Linux filesystem. It verified both canonical compiler builds and reproduced the control’s output hashes. [Help-output evidence](evidence/coreutils-option-markup-linux-local.json).

GNU Inetutils now has a bounded replacement for the private argp usage walks. Borrowed slices carry the options and short keys, and a Rust byte vector collects the argument-free shortcuts. Source replay found **1,484** fewer raw-pointer type occurrences across **26** archives. The first two Linux archive builds, `dnsdomainname` and `hostname`, both removed 57 in the walk. Across two Rust toolchains and GCC/Clang, **98,272** comparisons and four Memcheck runs covered formatted usage bytes, first short keys and first long-option addresses. The fixture checks the pre-wrap stream and initializes spare formatter bytes identically because repeated GNU C calls can wrap identical text differently at an exact margin. The global source count advances after grouped linking and canonical command checks. [Canonical results](evidence/inetutils-argp-usage-oracle.json) · [26-archive source ranking](evidence/inetutils-argp-usage-ranked.json) · [First two cold archives](evidence/inetutils-argp-usage-first-archives.json).

A read-and-hash check of two GNU Inetutils archives (46,862,668 bytes) took **27.9 seconds** through the host bind mount and **3.1 seconds** from a read-only Linux volume on this machine. Both paths returned the same two SHA-256 digests. To share already compiled inputs across grouped links, run `python3 scripts/grouped_link_archive_cache.py seed CONTROL SELECTION...` and pass `--linux-archive-cache` to the grouped linker. The installer verifies each archive before publishing it, and the linker rechecks the host bytes. [Reproducible read comparison](evidence/grouped-link-linux-archive-reads.json).

With `--linux-archive-cache`, grouped links reuse IPRoute2 and E2fsprogs engine archives already processed by GNU binutils. Reuse checks the input bytes, engine, mapper source, Linux image and saved output digest. In one local run, the namespace step for IPRoute2 `genl` took 71.5 seconds fresh and 8.4 seconds cached. E2fsprogs `e4defrag` took 11.1 and 0.7 seconds. Both outputs matched the archive bytes observed in the independent multicall link. [Measured archives and timings](evidence/changed-engine-namespace-reuse.json) · [Fresh and cached ELF comparison](tests/paired-engine-namespaces.py).

Removing 233 discarded, engine-private E2fsprogs functions eliminated 508 raw-pointer occurrences. With compatible compiler passes the verified source selection fell by **1,022 to 574,911** across 499 applet names. The separately linked E2fsprogs candidate passed 168 canonical command comparisons. [Archive, source and executable checks](evidence/cascaded-source-574911.json).

All 26 GNU Inetutils names passed **208** byte-for-byte `--usage` comparisons at margins 36 and 79 on the public-tested executable. The checks cover GCC and Clang upstream builds, explicit Rustbox commands and applet symlinks. [Output hashes and command status](evidence/inetutils-argp-usage-commands-control.json).

Compiler-checked C strings and their selected declaration passes removed **4,022 further raw-pointer type occurrences** across e2fsprogs-1.47.4, file-5.48. The grouped source census is **575,933**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-575933.json).

E2fsprogs archives containing the bounded OS-name lookup passed **35,024 canonical C ABI comparisons**. Their combined source changes remove **130** additional raw-pointer occurrences, bringing the selected sources to **579,955** across 499 applet names. [Exact compiler sources and archive checks](evidence/cascaded-source-579955.json).

Borrowing fixed util-linux option groups and removing compatible unused compiler source removed **108** pointer occurrences across 4 util-linux archives. The combined compiler-source count is **580,085** for 499 names. [Per-pass gains and archive hashes](evidence/cascaded-source-580085.json).

Shared glibc FILE definitions and their selected declaration passes removed **176 further raw-pointer type occurrences** across attr-2.6.0, coreutils-9.12. The grouped source census is **580,193**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-580193.json).

The IPRoute2 `bridge` archive removed **373 raw-pointer type occurrences** in 97 private functions discarded by the linker. The group, route-table and protodown comparisons passed on that archive. Grouped verification now checks the selected function names and their source hashes alongside the command comparison evidence. [Functions, archive and comparison hashes](evidence/iproute2-bridge-private-comparisons.json).

For `uuidgen`, `rename`, `col` and `column`, the original multicall matched canonical util-linux on **224 comparisons** of conflicting and repeated options. The test checks exit status and exact stdout and stderr bytes in two locales through both dispatch paths. Copying the same ELF into the Linux VM produced identical results for all 224 cases. [Per-case output hashes](evidence/util-linux-exclusive-option-commands-control.json).

Nine pending or previously failed archive slots in the 106-archive FFI schedule reused cold builds from the selected compiler sources. Each retained archive matched its original or rebased parent, its source receipt and the required FFI passes. The reused curl archive matches the input tested in 182 curl and Shadow comparisons. The compiler census already includes these archive receipts. [Per-archive reuse receipts](evidence/reused-ffi-cohort-archives.json).

The current compiler sources for ip passed the canonical device-group, route-table and protodown lookup suites after a cold build. This batch removes 3,728 further raw-pointer type occurrences and the grouped source census is **580,369**. [Compiler and archive test receipts](evidence/cascaded-source-580369.json).

The E2fsprogs directory walker uses checked offsets for record lengths and checksum tails. Across GCC, Clang and both Rust toolchains it matched canonical C on **1,074,320 comparisons** of status and output address. All four Memcheck runs passed. Compiler-source replay found 13 engines with the same implementation and 169 candidate pointer removals. Run `scripts/qualify_e2fs_dirent_tail.py rank CONTROL SELECTION OUTPUT` to reproduce the inventory. [Algorithm and ABI checks](evidence/e2fsprogs-dirent-tail-oracle.json) · [Per-engine compiler sources](evidence/e2fsprogs-dirent-tail-ranked.json).

The directory-walker baseline compares `debugfs` and `e2fsck` on 1 KiB and 4 KiB ext4 blocks with metadata checksums. It creates 151 files, deletes one, lists the directory, reads a non-UTF-8 filename and checks the filesystem. Both dispatch modes matched both canonical compilers in **32 comparisons**, including the resulting image bytes. [Baseline command and image hashes](evidence/e2fsprogs-dirent-tail-images-control.json).

Compiler-checked C strings and their selected declaration passes removed **2,790 further raw-pointer type occurrences** across ncurses-6.6. The grouped source census is **584,097**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-584097.json).

Shared glibc FILE definitions and their selected declaration passes removed **681 further raw-pointer type occurrences** across acl-2.4.0, coreutils-9.12, inetutils-2.8, m4-1.4.21. The grouped source census is **586,887**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-586887.json).

Two util-linux archives reproduced their exact linked bytes after removing six more raw-pointer type occurrences. This brings the tested 499-name executable to **650,419**. Its 2,850 canonical comparisons, 884 dispatch checks and 14,022 public comparisons all bind to the same executable hash. [Compiler, archive and executable evidence](evidence/grouped-public-650419.json).

Fresh compiler diagnostics confirmed 1,934 unused private inline helpers in zstd-1.5.7. Removing them reduced the selected source count by **2,477** to **587,568** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-587568.json).

Compiler-checked C strings and their selected declaration passes removed **2,366 further raw-pointer type occurrences** across kmod-34.3. The grouped source census is **590,045**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-590045.json).

Cold Linux builds confirmed **223** fewer raw-pointer types in constant-false GNU Coreutils macro expansions. The full compiler-source count is **592,411** across 499 names. [Source and archive checksums](evidence/cascaded-source-592411.json).

The executable with 3 socket-layout archive substitutions passed 300 affected-package comparisons against the canonical compilers and 10 live IPv6 loopback comparisons. [ELF, archive and command hashes](evidence/socket-layouts-grouped-multicall.json).

The util-linux exclusive-option check now has a pointer-free Rust implementation for its group and state traversal. The compiler requires the two borrowed arrays to have the same length. Across four GCC/Clang and Rust compiler pairs, all 485,212 comparisons matched the canonical C function’s first conflict and state updates, and all four Memcheck runs passed. Source replay found 47 matching applet modules in 12 archives, with 282 candidate pointer removals. [Canonical oracle results](evidence/util-linux-exclusive-options-oracle.json) · [Per-module counts](evidence/util-linux-exclusive-options-ranked.json).

The GNU Bison and Zstd archive replacements linked in the same dynamically linked multicall executable and passed **86 canonical command comparisons** across GCC and Clang. Their two cold source receipts account for **10,074 pointer occurrences**. The retained GNU linker map matches 10,211 symbol addresses in that executable. [Archive, command and executable hashes](evidence/bison-zstd-literal-multicall.json) · [Linker map verification](evidence/bison-zstd-literal-multicall-map.json).

Compiler-checked C strings and their selected declaration passes removed **3,934 further raw-pointer type occurrences** across e2fsprogs-1.47.4. The grouped source census is **592,634**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-592634.json).

Replaying the unused-layout scan after earlier source changes removed **203** additional raw-pointer occurrences in 10 cold archives. The selected source count is **596,568** across 499 names. [Verified compiler sources and archive bytes](evidence/cascaded-source-596568.json).

Across nine IPRoute2 engines, source replay removed 4,493 raw-pointer occurrences from discarded private functions after applying the routing-table, attribute-reader, socket-layout and compatible cleanup passes. The `rt_names` entrypoints remain available to the canonical archive tests. The cold builds recheck the removable set after compiler diagnostics and link each engine under its own namespace. [Per-engine source counts and hashes](evidence/iproute2-private-export-source-replay.json).

The executable for **650,425 raw-pointer type occurrences** across 499 public names passed **14,022 public command comparisons, 884 dispatcher checks and 2,850 canonical GCC/Clang comparisons**. The compiler-selected archive hashes match the physically linked inputs. [Source count, ELF hash and command reports](evidence/grouped-public-650425.json).

Bounded GNU option formatting, documentation lookups and compatible compiler cleanups removed **52** pointer occurrences across 4 Coreutils archives. The combined compiler-source count is **596,771** for 499 names. [Per-pass gains and archive hashes](evidence/cascaded-source-596771.json).

The 653,596-occurrence executable passed all **884 dispatch checks** and **14,022 public comparisons**. [Public test hashes and totals](evidence/grouped-public-653596.json).

The linker-map audit found 6,833 raw-pointer occurrences in discarded private functions whose source references stay within the removable set. It covers 38 matching IPRoute2, E2fsprogs and Inetutils archives. Of those occurrences, 1,153 are in functions referenced more than once. Each removal checks its whole-crate references, Rust syntax, function hash and engine namespace. For `e2undo`, source replay removed 210 occurrences in 89 private functions and another 366 through checked C strings. These candidates await Linux qualification before entering the combined count. [Group inventory](evidence/private-engine-export-groups-600252.json) · [e2undo source replay](evidence/e2undo-private-export-source-replay.json).

Compiler-checked C strings and their selected declaration passes removed **3,419 further raw-pointer type occurrences** across findutils-4.10.0. The grouped source census is **596,823**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-596823.json).

E2fsprogs has 48 additional control comparisons for `badblocks`, `e2freefrag` and `e4defrag`. Both entry paths matched canonical GCC and Clang on temporary regular files, including a formatted ext2 image, read-only block scans, filesystem reports and error cases. The tests compare exit status, output bytes and the bad-block list, and hash each input before and after execution. [Filesystem fixtures and control results](evidence/e2fsprogs-private-exports-filesystem-control.json).

The current control executable matched GNU Coreutils in all 128 exact help-output comparisons for `factor`, `od`, `seq` and `sort`. The comparisons cover both dispatch forms, GCC and Clang oracles, two locales and four terminal settings. Both programs receive the same applet name in `argv[0]`. [Control ELF and help-output hashes](evidence/coreutils-option-markup-baseline.json).

Two unreferenced private Less conversion wrappers accounted for **10** raw-pointer types. Their removal produced a different stripped executable of the same size and passed **88 canonical command comparisons** across both invocation forms, plus 16 help-output checks. The combined compiler-source count is **600,242**. [Less executable comparison](evidence/less-discarded-wrapper-multicall.json) · [Source recount](evidence/cascaded-source-600242.json).

GNU Coreutils option highlighting now has a bounded Rust byte-slice implementation. It matched the four canonical offsets in **723,040 comparisons** across GCC, Clang, two Rust toolchains and two locales. Four Memcheck runs repeated the C-locale cases. On the 600,571-occurrence sources, 96 generated formatters across 24 archives qualify for **392** fewer raw-pointer types from the traversal itself. Combining it with compatible outstanding passes projects **1,127** removals in total. The projection overlaps earlier batches. Reproduce it with `scripts/rank_coreutils_help_nodes.py CONTROL SELECTION OUTPUT --option-bounds`. [Canonical reference and test hashes](evidence/coreutils-option-bounds-oracle.json) · [Per-archive, per-pass counts](evidence/coreutils-option-bounds-ranked-600571.json).

Cold-building shared Linux socket layouts and compatible earlier pointer cleanups removed **319** additional selected Rust pointer occurrences across 3 archives. The full compiler-source count is **600,252**. [Per-archive counts, native ABI test and selection hashes](evidence/cascaded-source-600252.json).

Compiler-checked C strings and their selected declaration passes removed **4,635 further raw-pointer type occurrences** across e2fsprogs-1.47.4. The grouped source census is **600,571**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-600571.json).

Shared glibc FILE definitions and their selected declaration passes removed **695 further raw-pointer type occurrences** across inetutils-2.8. The grouped source census is **605,206**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-605206.json).

Compiler-checked C strings and their selected declaration passes removed **5,024 further raw-pointer type occurrences** across zstd-1.5.7. The grouped source census is **605,901**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-605901.json).

At the 610,949-occurrence compiler checkpoint, 298 unreachable block bodies contained 678 raw-pointer types in 56 archives. These come from translated C expressions guarded by literal `0 != 0`. The scanner preserves the condition and both braces, skips closures, async blocks, macros, items and attributed statements, and checks the candidate source hash for each module. Run `scripts/rank_dead_pointer_blocks.py CONTROL SELECTION OUTPUT` to reproduce the inventory. The 678 are pending cold compilation and executable checks. [Per-module source hashes and counts](evidence/dead-pointer-blocks-610949.json).

Fresh compiler diagnostics confirmed 14 unused private inline helpers in inetutils-2.8, procps-ng-4.0.7. Removing them reduced the selected source count by **24** to **610,925** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-610925.json).

The current compiler sources for arpd, tc passed the canonical device-group, route-table and protodown lookup suites after a cold build. This batch removes 3,834 further raw-pointer type occurrences and the grouped source census is **610,949**. [Compiler and archive test receipts](evidence/cascaded-source-610949.json).

GNU Coreutils documentation lookups and their unused layouts removed **210** raw-pointer occurrences across 6 cold archives. The selected source count is **614,783** for 499 names. [Per-archive lookup and layout totals](evidence/cascaded-source-614783.json).

Sharing compatible `msghdr` and `iovec` definitions projects **3,575 fewer raw-pointer field occurrences in 44 archives** on the 615,969-occurrence compiler selection. Replaying all 18 IPRoute2 engines after their attribute-reader and unused-layout changes gives **1,664** candidate removals within that routing scope. The two measurements overlap. Cold builds and canonical command checks determine which changes enter the multicall count. Use `scripts/qualify_socket_message_archives.py batch CONTROL SELECTION OUTPUT ARCHIVE...` for a resumable archive group. IPRoute2 uses `scripts/qualify_iproute2_group_route_tables.py --shared-socket-layouts` to preserve its route-specific comparisons. [Per-archive source inventory](evidence/socket-message-layout-candidates.json) · [IPRoute2 source replay](evidence/iproute2-post-socket-layouts.json).

Coreutils uses a six-entry pointer table to select the GNU Info node printed by `--help`. A safe Rust byte-slice match preserves the original name on a miss. It passed **315,416 canonical comparisons** on two Rust toolchains with GCC, Clang and Memcheck, including byte-valued names and fallback pointer identity. Running the unused-layout scan after this change identifies **503 source occurrences in 95 modules across 24 archives**. The standalone true/false archive has a checked production linker slot and passed 400 command comparisons on the existing multicall. [Lookup comparisons](evidence/coreutils-help-node-oracle.json) · [Per-archive arithmetic](evidence/coreutils-help-node-layouts.json) · [true/false command and linker inputs](evidence/coreutils-true-false-grouped-slot.json).

Reproduce the source counts with `scripts/rank_coreutils_help_nodes.py CONTROL SELECTION OUTPUT`. Run `scripts/qualify_coreutils_help_nodes.py batch CONTROL SELECTION STORE LEDGER ARCHIVE...` for cold builds, then `select CONTROL SELECTION LEDGER OUTPUT` with the same script for a complete compiler-source recount. The existing grouped link and canonical command runner uses each accepted archive.

Rustbox can share the translated Linux `msghdr` and `iovec` types while preserving the types exposed by each applet module. With GCC and Clang on both pinned Rust toolchains, the shared definitions matched all 13 native size, alignment and field-offset checks per profile. They also passed 2,244 local socket datagram comparisons covering empty buffers, every split of a 32-byte payload, scatter/gather order and the byte beyond the receive buffer. All four profiles passed Memcheck. [Canonical ABI and socket results](evidence/socket-message-layout-abi.json).

The grouped link uses the local Docker volume `rustbox-optimized-dsfield-97ea665cc595e04d`. All 27 production linker inputs for the 26 GNU Inetutils programs match their independently regenerated checksums on that volume. An older volume contained the same control executable and a different telnetd archive. The linker now checks the installed parent slots before preparing large groups, reuses the verified parent bytes and regenerates the private symbol names of every changed archive. [Control, linker slots and source checksums](evidence/inetutils-optimized-control-slots.json).

Shared glibc FILE definitions and their selected declaration passes removed **976 further raw-pointer type occurrences** across flex-2.6.4, inetutils-2.8, util-linux-2.42.4. The grouped source census is **614,993**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-614993.json).

An additional **904 raw-pointer type occurrences** were removed from source while reproducing the archives used in the tested executable. The full compiler recount is **651,932** across 499 applet names. The executable passed 2,850 affected-package comparisons. [Exact archive bytes, executable and source selection](evidence/ffi-validated-651932.json).

The executable linked from the 653,596-occurrence selection passed **2,850 canonical command comparisons**. Matching the exact archive bytes against retained compiler receipts removed another 760 source occurrences across 12 archives, giving **652,836** on that same ELF. [Source recount, ELF hash and canonical evidence](evidence/ffi-grouped-tested-652836.json).

The grouped sources with **653,596 raw-pointer type occurrences** now have a physically tested Linux executable. All 38 canonical suites passed across 19 packages (2,850 comparisons). [Link inputs, executable and command tests](evidence/grouped-elf-653596.json).

The control executable’s GNU linker map identifies a further set of functions to investigate. Across the 626,874-occurrence compiler sources, 4,840 translated functions have a discarded Rust section, a single spelling of their identifier in the archive’s Rust source, and no unqualified symbol in the executable. They account for 8,077 raw-pointer occurrences in archives with matching control bytes and 7,972 in archives that have since changed. These figures are candidates for inspection. Crediting a removal requires checking the private ABI, source, resulting executable and canonical behavior. The scan checked 10,214 symbol addresses against the executable. Reproduce it with `scripts/rank_discarded_c_exports.py CONTROL SELECTION MAP ELF OUTPUT --details FUNCTIONS`. [Per-archive linker and source evidence](evidence/linker-discarded-exports-626874.json).

Grouped links now retain the candidate's GNU ld map as `linked/link.map.gz`. To inspect a tested candidate, run `scripts/rank_discarded_c_exports.py CONTROL SELECTION GROUP/linked/link.map.gz GROUP/linked/rustbox OUTPUT --tested-group GROUP`. The scan verifies both map hashes, the executable, the selection used for the physical link and the affected-package command receipt. It compares each inspected archive with the bytes selected for that executable. Older groups require a new link to produce a map with this receipt.

Compiler-checked C strings and their selected declaration passes removed **4,752 further raw-pointer type occurrences** across tar-1.35. The grouped source census is **615,969**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-615969.json).

Fresh compiler diagnostics confirmed 147 unused private inline helpers in shadow-4.20.4. Removing them reduced the selected source count by **1,103** to **620,721** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-620721.json).

Compiler-checked C strings and their selected declaration passes removed **5,050 further raw-pointer type occurrences** across bison-3.8.2. The grouped source census is **621,824**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-621824.json).

Scanning the **626,874-occurrence** selected sources a second time found **2,345 pointer occurrences in newly unused C layouts across 41 of 127 static archives**. The first cold-build group covers ten E2fsprogs, LZ4 and util-linux archives. On the routing sources, scanning after the owned tables, shared structs, ancillary iterator and integer-reader rewrites found **1,019 occurrences across 16 engines** before any compiler-nominated private helper deletions. These are source projections pending cold builds. Use `scripts/rank_unused_c_types.py CONTROL --selection SELECTION` for the cross-package scan and `--post-unused-c-types` on the IPRoute2 qualifier to perform both passes in one build. [Cross-package ranking](evidence/selected-unused-layouts-626874.json) · [Per-engine replay](evidence/iproute2-post-unused-layouts.json).

The curl and Shadow archive replacements linked in the same multicall executable and passed **182 canonical command comparisons** across GCC and Clang. Their two cold source receipts account for **14,167 pointer occurrences**. [Archive, command and executable hashes](evidence/curl-shadow-literal-multicall.json).

The IPRoute2 lookup archive passed all three lookup suites. The resulting multicall matched both canonical compilers on 55 public protodown commands per compiler across five configuration profiles. [ELF, archive and public results](evidence/iproute2-protodown-lookup-multicall.json).

Fresh compiler diagnostics confirmed 2 unused private inline helpers in e2fsprogs-1.47.4. Removing them reduced the selected source count by **4** to **626,874** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-626874.json).

Fresh compiler diagnostics confirmed 4 unused private inline helpers in e2fsprogs-1.47.4. Removing them reduced the selected source count by **8** to **626,878** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-626878.json).

An additional **1,119 raw-pointer type occurrences** were removed from source while reproducing the archives used in the tested executable. The full compiler recount is **659,167** across 499 applet names. The executable passed 1,238 affected-package comparisons, 884 dispatch checks and 14,022 public comparisons. [Exact archive bytes, executable and source selection](evidence/ffi-validated-659167.json).

Fresh compiler diagnostics confirmed 98 unused private inline helpers in e2fsprogs-1.47.4. Removing them reduced the selected source count by **204** to **626,886** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-626886.json).

IPRoute2’s four native-endian attribute readers now have an optional fixed-width Rust implementation. Each reader loads exactly one byte array after the four-byte routing header, with a compile-time check for the header size and alignment constant. The 64-bit reader accepts a payload at a four-byte boundary. The pinned IPRoute2 and Linux UAPI headers passed **163,856 scalar comparisons**, including guard-page cases, across two Rust toolchains and both GCC and Clang. All four Memcheck runs passed. Replaying the change after the preceding routing edits matched **310 reader definitions in 146 compiled modules across 18 engines**, equivalent to 930 pointer occurrences before private-helper diagnostics. The rolling count includes a reader change when its archive qualifies. [Canonical comparisons](evidence/iproute2-attribute-reader-oracle.json) · [Per-engine source replay](evidence/iproute2-attribute-reader-composition.json).

Compiler-checked C strings and their selected declaration passes removed **7,363 further raw-pointer type occurrences** across curl-8.23.0. The grouped source census is **627,090**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-627090.json).

Fresh compiler diagnostics confirmed 20 unused private inline helpers in inetutils-2.8. Removing them reduced the selected source count by **84** to **634,453** across 499 applet names. [Cold archive hashes and source recount](evidence/cascaded-source-634453.json).

An exact archive-byte recount removed **947 more raw-pointer type occurrences** across 13 archives. The selected compiler sources now contain **634,537** across the 499 applet names. [Per-archive source and byte receipts](evidence/cascaded-source-634537.json).

All 18 IPRoute2 engines can now check private inline helpers in the same cold build as the owned route, device-group and protodown lookups, shared FILE definitions and bounded ancillary iterator. Replaying all 18 earlier source digests found **1,867 private names eligible for diagnostic checks**. Each candidate archive still runs its per-engine canonical lookup tests. Reproduce the source check with `scripts/check_route_closed_composition.py` and the build with `scripts/qualify_iproute2_group_route_tables.py --closed-helpers`. [Per-engine compiler and diagnostic source hashes](evidence/iproute2-closed-composition.json).

Compiler-checked C strings and their selected declaration passes removed **6,804 further raw-pointer type occurrences** across shadow-4.20.4. The grouped source census is **635,484**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-635484.json).

Rust suppresses unused-function diagnostics for leading-underscore names. GNU ftpd and E2fsprogs e4defrag produced zero removals in the original diagnostic pass. The optional `--probe-hidden` mode in the private-inline ranker and batch builder gives each eligible private function a collision-checked name of the same byte length in a disposable diagnostic copy. The final compiler sees the original spelling for every surviving definition. Two scans of the 642,296-occurrence selection found **14,177 candidate occurrences in 4,489 functions across 70 archives**. Linux regressions on Rust 1.99.0 and nightly-2023-04-15 cover exact offsets, compiler flags, live callers and references from included files. [Per-archive candidate counts](evidence/closed-inline-underscore-rank-642296.json).

The current compiler sources for ip passed the canonical device-group, route-table and protodown lookup suites after a cold build. This batch removes 8 further raw-pointer type occurrences and the grouped source census is **642,288**. [Compiler and archive test receipts](evidence/cascaded-source-642288.json).

The executable with **660,286 raw-pointer type occurrences** in its verified source selection passed **884 dispatch checks**, **14,022 public command comparisons**, and 1,238 affected-package comparisons. The source and command receipts identify the same ELF SHA-256. [Source selection and test hashes](evidence/ffi-grouped-public-660286.json).

The executable built from the **661,191-occurrence** selection passed all **884 dispatch checks** and **14,022 public comparisons**, following 1,238 affected-package checks against the canonical compilers. [Executable and public suite hashes](evidence/ffi-grouped-public-661191.json).

GNU ping6 with the bounded ancillary-data iterator passed 266 Inetutils command comparisons and ten live IPv6 loopback comparisons. Five payload lengths from zero through 1,232 bytes matched GNU ping6 with both canonical compilers, including the kernel-reported hop limit and the packet counts. [Verified executable, archives and comparison receipts](evidence/ping6-ffi-multicall.json).

The Procps-ng archive with 4,438 checked C strings and 77 fewer repeated declaration occurrences passed all 102 Procps-ng command comparisons against GCC and Clang on the linked multicall executable. [Verified executable, archives and comparison receipts](evidence/procps-ffi-multicall.json).

On the 652,264-occurrence compiler selection, two independent scans identified 19,936 raw-pointer type occurrences in private inline functions with no incoming references from the rest of their module. The ranking covers 73 archives. Reproduce it with `scripts/rank_closed_inlines.py RELEASE --selection SELECTION`. Each removal still requires fresh compiler diagnostics at the selected source offsets, a cold archive build and source replay. [Per-archive ranking](evidence/closed-inline-rank-652264.json).

Run `scripts/batch_closed_inlines.py RELEASE RANKING OUTPUT --selection SELECTION` to build the ranked archives. Use repeated `--archive` options for a smaller cohort. The builder overlays the selected sources in a disposable crate, asks the pinned Rust compiler for unused-function diagnostics and checks each reported byte offset against the Rust syntax tree. The host independently replays each cold build. Use `scripts/select_closed_inline_batch.py RELEASE PREVIOUS OUTPUT ARCHIVE_DIR ...` to recount compatible results across all applets.

Shared glibc FILE definitions and their selected declaration passes removed **734 further raw-pointer type occurrences** across util-linux-2.42.4. The grouped source census is **642,296**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-642296.json).

The bounded ancillary-message iterator, shared FILE and leaf structs and their selected declaration passes removed **281 further raw-pointer type occurrences** across inetutils-2.8. The grouped source census is **643,030**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-643030.json).

Compiler-checked C strings and their selected declaration passes removed **8,953 further raw-pointer type occurrences** across procps-ng-4.0.7. The grouped source census is **643,311**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-643311.json).

Two source recounts preserved the exact archive bytes of their respective multicall executables. The one that passed 884 dispatch and 14,022 public cases now accounts for **663,604 pointer occurrences**, 438 fewer across bc, two Coreutils archives, ncurses and IPRoute2 RDMA. The executable that passed 1,238 affected-package comparisons accounts for **660,286**, 146 fewer across bc, the same Coreutils archives, RDMA and tc. Both recounts cover all 499 applet names. [Fully tested executable and source selection](evidence/ffi-tested-663604.json) · [Affected-package executable and source selection](evidence/ffi-grouped-tested-660286.json)

The bounded Rust implementation of glibc’s `CMSG_NXTHDR` uses checked offsets and retains three pointer types at its C interface. The exact prior translation has nine. The scanner found it in 961 compiler inputs across 67 archives, a potential reduction of **5,766 pointer types**. Across two Rust toolchains and both canonical C compilers, the helper matched glibc on 123,975 header-length cases per compiler pair and on descriptor and credential headers actually received over a local Unix socket. All four profiles passed Memcheck. GNU Inetutils ping6 is the first combined cold build. [glibc oracle](evidence/ffi-cmsg-glibc-oracle.json) · [Per-archive candidate counts](evidence/ffi-cmsg-ranked-652515.json)

All 18 IPRoute2 engine source replays preserved the existing group, routing-table, protodown and FILE changes when applying the iterator. The iterator adds 2,604 source removals, bringing the protodown, FILE and iterator total to 10,236 beyond the paired group and routing-table changes. Use `--bounded-cmsg` on the IPRoute2 builder or `--also-bound-cmsg` on a ranked literal or layout batch to compile the changes together. [Per-engine compiler receipts](evidence/iproute2-protodown-stdio-cmsg-source.json)

Shared C leaf structs and their selected declaration passes removed **251 further raw-pointer type occurrences** across bc-1.08.2, coreutils-9.12. The grouped source census is **652,264**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-652264.json).

Shared C leaf structs and their selected declaration passes removed **128 further raw-pointer type occurrences** across coreutils-9.12. The grouped source census is **652,515**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-652515.json).

The current compiler sources for ip passed both owned IPRoute2 lookup suites after a fresh build. This batch removes 538 further raw-pointer type occurrences and the grouped source census is **652,643**. [Compiler and archive test receipts](evidence/cascaded-source-652643.json).

The Linux multicall that passed 1,238 canonical comparisons now has **660,432 raw-pointer type occurrences** in its verified compiler inputs across 499 applet names. Thirteen cold archives reproduced the exact bytes in that executable and removed 759 occurrences beyond 661,191. Zstd accounted for 253, two Coreutils archives for 149, and GNU bc for 132. [Archive-by-archive gains and executable hash](evidence/ffi-grouped-tested-660432.json) · [Compiler selection delta](batches/ffi-grouped-tested-660432.delta.json).

The grouped executable passed 1,238 canonical comparisons. Its verified compiler selection has **662,944 raw-pointer type occurrences** across 499 names. [Executable and archive identity](evidence/ffi-grouped-tested-662944.json).

Shared glibc FILE definitions and their selected declaration passes removed **223 further raw-pointer type occurrences** across coreutils-9.12. The grouped source census is **653,181**. The ELF command checks run separately. [Archive, source and layout counts](evidence/cascaded-source-653181.json).

The grouped executable with **665,456 raw-pointer type occurrences** in its compiler sources passed 1,238 canonical command comparisons. [Physical Linux link, archive hashes and command reports](evidence/ffi-grouped-tested-665456.json).

The grouped ELF passed 1,238 canonical comparisons. Every archive input matches the **661,191-occurrence** compiler census. [Physical link and test attestation](evidence/ffi-grouped-tested-661191.json).

The glibc `FILE` layout still repeats **21,222 raw-pointer fields in 51 archives** in the 653,404-occurrence selection. Sharing retains one complete definition per archive. The first wave covers 18 archives and 4,014 repeated fields. The other archives overlap active C-string or IPRoute2 work. Replaying the source edits for Gawk, Flex and GNU Inetutils `talkd` removed 1,335 occurrences in total, including 57 from earlier declaration passes. These trials enter the grouped count after cold compilation and source verification. [Full layout ranking](evidence/ffi-stdio-layouts-ranked-653404.json) · [First wave and source hashes](evidence/ffi-stdio-layout-wave.json).

Use `scripts/rank_stdio_layouts.py CONTROL --selection SELECTION` to reproduce the ranking. Pass its JSON to `scripts/build_ffi_literal_batch.py CONTROL SELECTION RANKING OUTPUT --shared-stdio-layouts`. The first wave uses `--defer-literals` with the current literal ranking, `--exclude-package iproute2-7.3.0` and the three declaration rankings. `scripts/select_ffi_literal_batch.py` replays the final archive receipts before enrolling them.

The GNU printf archive with 96 checked C strings and 192 fewer explicit raw-pointer casts passed all 160 command comparisons against each of the GCC and Clang builds of GNU Coreutils. [Multicall executable, canonical binaries and test reports](evidence/printf-checked-literals-multicall.json). A further 160 comparisons checked raw arguments, octal escapes, and output after an embedded NUL in both dispatch modes across five locales. Together the suites passed **480 command comparisons**. A separate C caller checked all 255 nonzero byte values followed by a terminating NUL on both Rust toolchains. [Byte-output and C-interface results](evidence/printf-literal-byte-commands.json).

The cascaded-with-e2fs executable has a verified compiler selection with **664,223 raw-pointer type occurrences** across 499 names. All 890 canonical command comparisons apply to its executable SHA-256. [Compiler inputs and executable evidence](evidence/cascaded-with-e2fs-projected-664223.json) · [Physical link](evidence/cascaded-with-e2fs-673727.json).

A single Linux executable now combines 5 direct E2fsprogs archive rebuilds with the grouped Cargo package rebuilds. The verified selection has **673,727** raw-pointer occurrences. It passed 890 GCC and Clang command comparisons. [Physical executable and suites](evidence/cascaded-with-e2fs-673727.json) · [Compiler inputs](batches/cascaded-with-e2fs-673727.json).

GNU Bison, Flex, M4, pkgconf, Procps-ng and XZ passed **764 command comparisons** on the previously public-tested multicall, 382 against each compiler. Bison generated and ran C and C++ parsers, and Flex generated scanners. [Compiler, driver, report and executable hashes](evidence/grouped-six-package-commands.json).

Compiler-checked C strings and their selected declaration passes removed **192 further raw-pointer type occurrences** across coreutils-9.12. The grouped source census is **653,404**. The ELF command checks run separately. [Archive, source and conversion counts](evidence/cascaded-source-653404.json).

Scanning the **653,596-occurrence** source selection found **38,307 convertible C-string literals across 34 archives**. They contain 76,614 explicit raw-pointer casts. Each conversion checks the bytes and NUL terminator in Rust and retains the pointer extraction at the C interface. The batch uses native C strings for 21,798 literals and the pinned 2023 compiler’s checked literal macro for 16,509. GNU printf’s 96 conversions reproduced the earlier candidate archive exactly. The batch composes remaining declaration passes before the string conversion and cold-builds the resulting source once per archive. [Archive ranking](evidence/ffi-literals-ranked-653596.json) · [Linux compiler fixtures and printf archive](evidence/ffi-literal-toolchain-checks.json).

Use `scripts/rank_c_string_literals.py CONTROL --selection SELECTION` to regenerate the ranking, then `scripts/build_ffi_literal_batch.py CONTROL SELECTION RANKING OUTPUT` to build it. Supply the three `--declaration-ranking` inputs to include the scalar, shared-layout and static declaration passes. `scripts/select_ffi_literal_batch.py` checks the current compiler sources before enrolling completed archives. The candidate estimate enters the multicall census through those per-archive checks.

The grouped compiler sources contain **653,596 raw-pointer type occurrences** after a further reduction of **2,125** across ACL (1,062), GNU tar (649) and GNU grep (414). Replaying both selections confirmed that each previously removed source byte stays removed. All three changed archives are queued for a combined Linux link and canonical command checks. [Compiler and archive evidence](evidence/cascaded-source-653596.json) · [Reproducible selection changes](batches/cascaded-source-653596.delta.json). To reproduce the combined check, run `python3 scripts/qualify_package_rebuilds.py CONTROL SELECTION LINK_LOG OUTPUT --selected-only --public`. A retry reuses passing public batches with matching executable and harness hashes.

The grouped sources now contain **655,721 raw-pointer type occurrences**. Gawk removed another 45 and Zstd removed 253 with byte-identical archives. [Compiler census and archive hashes](evidence/cascaded-source-655721.json).

A source replay on 37 overlapping archive selections found a further **1,160 possible removals** on their improved parents. The build queue can now apply all remaining eligible passes to that parent in one cold build. Run the cohort builder with `--rebase-on SELECTION --cohort NUMBER` to fill outstanding slots. Both workers share the cohort ledger, and linking rechecks the pinned parent manifest. The 1,160 enter the count as their builds qualify. [Per-archive source replay](evidence/ffi-rebased-source-ranking.json).

The compiler inputs for the tested multicall now contain **664,042 raw-pointer type occurrences** across 499 applet names. Removing 124 unused Zstd declarations eliminated 253 occurrences. Gawk added 45 removals to its previous 208, with 30 in foreign static declarations and 15 in scalar aliases. Both archives matched the bytes linked into the executable that passed 884 dispatcher checks and 14,022 public cases. To recount specific archives together, pass their cold-build directories directly to `scripts/recount_identical_ffi.py`. [Compiler census and archive hashes](evidence/ffi-tested-664042.json) · [Selection delta from 664,340](batches/ffi-tested-664042.delta.json) · [Public command results](evidence/cascaded-public-677273.json).

Grouped links now reuse each unchanged IPRoute2 or E2fsprogs archive from the control link after checking its input and output hashes. GNU binutils reproduced the installed inputs for arpd, dcb, lsattr and chattr. A mixed-archive fixture also checked that a changed engine gets a fresh symbol rewrite. [Linux archive comparisons](evidence/paired-engine-namespace-reuse.json).

Bison and Less bring the grouped compiler census to **656,019 raw-pointer type occurrences**. Bison’s two unused private helpers remove 15 more on top of its 422 deleted foreign-declaration occurrences. Less removes 46 across shared function and static declarations. Both rebuilt archives reproduce their original bytes. [Compiler census](evidence/cascaded-source-656019.json) · [Per-archive source changes](batches/cascaded-source-656019.delta.json).

The compiler inputs for the tested multicall contain **664,340 raw-pointer type occurrences** across 499 names. File’s combined build retained the earlier 19 removals and added 5. Less removed 27 occurrences in scalar aliases and 19 in foreign static declarations. Bison retained its earlier 422 removals and added another 15 from private helpers. All three archives reproduced the bytes in the executable that passed 884 dispatcher checks and 14,022 public cases. The rebuilt archives also passed 348 File and 44 Less comparisons against canonical GCC and Clang builds. [Compiler census and archive tests](evidence/ffi-tested-664340.json) · [Compiler selection delta](batches/ffi-tested-664340.delta.json) · [Public command results](evidence/cascaded-public-677273.json).

Seven IPRoute2 engines now use the owned device-group and route-table implementations in the grouped build. Their complete Rust compiler inputs and archive bytes matched the previously tested builds for arpd, dcb, devlink, dpll, genl, ifstat and lnstat. This removes **3,766 raw-pointer type occurrences**, leaving **656,080** across the grouped compiler sources. The other eleven engines have different inputs and are queued for individual rebuilds and canonical comparisons. [Source census and archive identities](evidence/cascaded-source-656080.json) · [Per-engine lookup checks](evidence/iproute2-joint-owned-group-table-all.json).

The multicall executable with 664,406 raw-pointer type occurrences in its compiler inputs passed **884 dispatcher checks and all 14,022 public differential cases**. The replay verified 36 previously passing batches by executable and harness hashes. It reran 530 Coreutils cases and 39 util-linux cases. The operand-free `ls` comparisons now run in a private directory with fixed timestamps. [Public suite results](evidence/cascaded-public-677273.json) · [Compiler census](evidence/ffi-tested-664406.json).

The four Coreutils and util-linux sample batches passed **2,140 canonical comparisons** on the same tested ELF, 1,070 each against GCC and Clang. The checks cover ten Coreutils commands, GNU install, and two util-linux batches including cfdisk diagnostics and disk-image contents. [Per-batch command and compiler hashes](evidence/small-batch-grouped-canonical.json).

Twelve more cold-built archives bring the grouped compiler census to **659,846 raw-pointer type occurrences**, a further reduction of 1,345. They cover seven Inetutils engines plus fuse2fs, File, Flex, M4 and Coreutils batch 23. The cohort linker will include these archives with the next group and check the affected commands on the resulting executable. [Compiler census](evidence/cascaded-source-659846.json) · [Reproducible source selection](batches/cascaded-source-659846.delta.json).

All 106 scheduled archives now have a production link adapter. The final six packages (Bison, Flex, M4, pkgconf, Procps-ng and XZ) reproduced eleven files used at twelve linker positions. Procps supplies shared runtime objects to Shadow and E2fsprogs and appears twice in the link. Package command qualification is tracked separately. [Exact linker arguments and hashes](evidence/grouped-generator-link-slots.json).

The grouped linker reproduced the File and Less archives at their production linker positions, including 135 private symbols for File and 639 for Less. On the tested multicall, File matched 174 canonical cases and Less matched 22 in each dispatch mode against each compiler, for **784 command comparisons**. The File run also verified the compiled magic database. [File and Less linker inputs and command results](evidence/file-less-grouped-command-baseline.json).

The executable that passed 722 canonical command comparisons now accounts for **664,406 raw-pointer type occurrences** across 499 names. Replaying twenty compatible archive selections removed another 1,943 occurrences from its compiler inputs and preserved every selected archive byte. [Tested ELF and compiler census](evidence/ffi-tested-664406.json).

The separate grouped build has **661,191 occurrences** in its compiler inputs, 1,753 fewer than its previous census. The recount selected the strongest compatible cold build per archive and checked its exact parent source bytes. Its combined executable is still in qualification. [Source census and twenty archive changes](evidence/cascaded-source-661191.json).

All 25 Coreutils and util-linux archives in the pointer-removal queue reproduced their production linker inputs byte for byte. Fourteen archives link directly and eleven use private symbol names. Coreutils batch 01 occupies two positions in the link and supplies 328 runtime objects shared with gzip. [Archive hashes and all 26 linker positions](evidence/small-batch-production-link-slots.json).

The grouped linker can replace any of the 26 GNU Inetutils archives individually. Regenerating all 26 reproduced the installed archives byte for byte, including all 4,625 private symbol mappings. Telnet’s separate printf object also matched its production linker input. The existing multicall passed 133 command cases against each of the GCC and Clang builds. To repeat the archive comparison on Linux, run `python3 tests/grouped-inetutils.py CONTROL LINK_LOG OUTPUT` with the pinned Coreutils and Inetutils build volumes mounted. [Archive and command results](evidence/inetutils-grouped-link-and-commands.json).

The same grouped build now accepts GNU bc’s single archive for both `bc` and `dc`. After removing one unused private helper, its 248 private symbols mapped to a byte-identical production input. The tested multicall matched GNU bc and dc on 46 command cases per compiler. [GNU bc and dc results](evidence/gnu-bc-cohort-commands.json).

Seven previously built archives reduce the compiler-source count for the current grouped link from 665,456 to **662,944**. The 2,512 occurrences come from GNU tar, Bison, ACL, Procps-ng and three E2fsprogs utilities. Each archive matches the bytes selected by the pending physical link. The earlier executable that passed 722 canonical comparisons now has **666,349** occurrences in its verified compiler sources after selecting the three GNU patch declaration cleanups together. [Seven-archive source replay](evidence/cascaded-source-662944.json) · [Changes from 665,456](batches/cascaded-source-662944.delta.json) · [Tested executable and compiler receipts](evidence/ffi-tested-666349.json).

Before linking a package wave, run `scripts/select_package_wave_link.py CONTROL SELECTION QUEUE OUTPUT --wave N GROUP...` to find a tested executable with matching package inputs. The lookup checks untouched archive slots against the original compiler control and verifies the physical ELF hash.

Package-wave verification reuses a completed batch when the ELF, canonical binaries, compiler database, manifest, driver and invocation match. The Linux fixture executed 800 GNU comparisons across both compilers and reused 400. Receipts missing an invocation hash triggered a fresh run. The stdbuf comparison also checks the compiler-specific preload helper. [Test and hashes](evidence/package-wave-canonical-reuse.json) · [Reproduction](tests/package-wave-reuse.py).

The small-batch command checks now have pinned canonical inputs for **23 Coreutils batches and 14 util-linux batches**. The inventory records GCC and Clang compilation databases, executable hashes and the uninstalled libraries used by util-linux wrappers. Regenerate it inside the Linux build environment with `python3 -B scripts/grouped_small_batches.py OUTPUT`. [Canonical compiler and program hashes](evidence/small-batch-canonical-programs.json).

GNU gzip is registered for grouped archive builds. Its 14 public names passed **432 comparisons** on the tested executable, covering all 108 cases through applet symlinks and `rustbox COMMAND` against GCC and Clang builds of GNU gzip. Rebuilding the Rust and gnulib link inputs reproduced both production archive hashes after coalescing 328 shared runtime members. [Command and archive results](evidence/gnu-gzip-cohort-commands.json).

The current grouped link selects compiler sources with **665,456 raw-pointer type occurrences**. A full replay of four cold Linux archives removes 554 occurrences beyond the 666,010 checkpoint. Diffutils removes 273, `tune2fs` removes 190, GNU patch removes 46, and curl removes 45. The Diffutils and patch archives retain their previously selected bytes. The grouped executable and its command suites are being checked. [Per-archive and per-pass evidence](evidence/cascaded-source-665456.json) · [Reproducible selection](batches/cascaded-source-665456.delta.json).

The grouped build has **666,010 raw-pointer type occurrences** in its compiler-source selection. Four compatible cold archives remove another 238 from the 666,248 selection. This includes three additional occurrences in GNU patch. The grouped build driver accepts this manifest with `--unchanged-selection`, checks the archive hashes and keeps the stronger compatible input for each archive. The `follow` command runs canonical suites on completed groups and the 884 dispatcher and 14,022 public cases on the final executable. [Source census](evidence/cascaded-source-666010.json) · [Compiler selection delta](batches/cascaded-source-666010.delta.json).

The compiler inputs for the tested multicall executable now contain **666,398 raw-pointer type occurrences** across 499 applet names. Four byte-identical Linux archives account for the 286-occurrence reduction from 666,684. They remove 184 occurrences in Inetutils `ftpd`, 51 in Flex, 45 in Coreutils and 6 in GNU bc. Their archive hashes match the inputs to the executable that passed 722 canonical command comparisons. [Archive hashes and executable evidence](evidence/ffi-tested-666398.json) · [Compiler selection delta](batches/ffi-tested-666398.delta.json).

Three Linux archive builds bring the compiler-source count to **666,248 raw-pointer type occurrences** across 499 names. The reductions beyond the 666,757 checkpoint are 234 in `e2fsck`, 224 in `debugfs` and 51 in Flex. The grouped executable check is pending. [Archive receipts](evidence/cascaded-source-666248.json) · [Reproducible compiler selection](batches/cascaded-source-666248.delta.json).

The next batch covers 106 archives. For each archive, `scripts/qualify_ffi_cohort.py build` applies the ranked scalar-alias, shared-layout and foreign-static declaration cleanups in sequence. It counts the final compiler inputs, reuses a cold archive when the source and compiler receipts match, and otherwise builds the resulting archive once. The batch records failures by archive for `--retry-failed`. The `link` command combines completed groups into one multicall executable and runs the affected canonical command suites. [Batch driver](scripts/qualify_ffi_cohort.py) · [Mixed C/Rust regression](tests/ffi-cohort.py).

The cascaded-packages executable has a verified compiler selection with **666,684 raw-pointer type occurrences** across 499 names. All 722 canonical command comparisons apply to its executable SHA-256. [Compiler inputs and executable evidence](evidence/cascaded-packages-projected-666684.json) · [Physical link](evidence/cascaded-packages-677273.json).

The physical Linux build containing 11 changed package archives, including 4 cascaded declaration cleanups, has **677,273** pointer type occurrences across its compiler inputs. All **722** canonical comparisons passed across **22** GCC and Clang suites. [Executable and tests](evidence/cascaded-packages-677273.json) · [Compiler selection](batches/cascaded-packages-677273.json).

A scan of unannotated private C functions found **706 candidate raw-pointer type occurrences in 12 archives**. LZ4 accounts for 249, IPRoute2 `tc` for 167 and `ip` for 158. The build removes a closed group only after rustc identifies the unused functions at the expected source offsets. It then rebuilds the archive and independently replays the edits. Run `scripts/rank_closed_inlines.py CONTROL --private-c` to produce a ranking and `scripts/batch_closed_inlines.py CONTROL RANKING OUTPUT --private-c` to verify it. [Compiler-input ranking](evidence/private-c-helper-ranking.json). The private-helper batch starts with the largest estimated reduction. A fresh private-helper or unused-type build already includes an independent source replay. Resuming either batch replays saved archives and checks their hashes against the compiler receipts.

GNU `cmp` now has a candidate implementation that compares the initialized bytes in each input buffer as Rust slices. It removes the sentinel writes and the unbounded newline search. The compiler-source replay removes 24 raw-pointer type occurrences and 21 pointer offsets beyond the earlier Diffutils cleanup. Linux GCC and Clang each passed 116,421 comparisons against the original GNU C functions. To reproduce the checks, run `python3 -B tests/cmp-bounded-buffers/compare.py --cc gcc` or substitute `clang-18`. Pass `--include-cmp` to the Diffutils bounded-parser archive build to select it. [Compiler inputs and function results](evidence/cmp-bounded-buffer-sources.json). The public command baseline covers 271 cases. Each compares exit status, stdout and stderr across canonical GCC and Clang builds, the `cmp` symlink and `rustbox cmp`. A linked build that selects the new buffers must reproduce all four results per case. [Command baseline](evidence/cmp-bounded-buffer-command-baseline.json). The cold Linux archive reproduced the 24-occurrence reduction. Its compiler selection has 666,757 raw-pointer occurrences and is queued for a grouped multicall link. [Cold archive and source census](evidence/cascaded-source-666757.json) · [Selection delta](batches/cascaded-source-666757.delta.json). The subsequent grouped Diffutils build removes 244 repeated raw-pointer type occurrences from function declarations and 29 from global declarations. It produces exactly the same archive. Linking its `cmp` entry point to the existing bridge reproduced the canonical status, stdout and stderr for all 271 cases. Reproduce with `python3 -B scripts/check_cmp_buffers.py --archive ARCHIVE_DIRECTORY OUTPUT.json`. [Grouped archive command evidence](evidence/diffutils-grouped-cmp-commands.json).

Rustbox can share repeated imports of the same C global object. A match requires identical symbol spelling, object mutability and pointee type, including the full path of a shared Rust struct. The ranking found **1,247 candidate pointer occurrences across 78 archives**. A Diffutils source replay removed 29 duplicate occurrences across eight globals. A C driver verified storage addresses and cross-module writes for all 256 byte values before and after the change. Use `--statics` with `scripts/rank_scalar_ffi.py` and `scripts/build_scalar_alias_chains.py` to reproduce the ranking and cold builds. [Ranking and source replay](evidence/foreign-pointer-static-ranking.json).

Private C declarations can also share an import when their signatures use the same re-exported Rust structure. The scanner compares the full crate path of each type. This found **3,225 candidate pointer occurrences in 40 archives**. A source replay on GNU Diffutils removed 244 repeated occurrences across nine functions, including 35 declarations each of `__getdelim`, `__overflow` and `__uflow`. Reproduce with `python3 -B scripts/rank_scalar_ffi.py CONTROL --shared-layouts` and pass `--shared-layouts` to the cold-build script. Use `python3 -B scripts/recount_identical_ffi.py CONTROL PREVIOUS OUTPUT BATCH --tested COMMAND_REPORT --elf BINARY` to bind compatible archive replacements to a tested executable. [Ranking and Diffutils source replay](evidence/shared-layout-ffi-ranking.json).

The next compiler selection has **666,781 raw-pointer type occurrences** across 499 names (597,037 when identical source files count once). On top of the 667,728 checkpoint, IPRoute2 `ip` removes 532, GNU sed removes 399 and the bounded GNU diff builder removes 16. All three archives were cold-built. To restore the selection, expand the 667,728 delta first, then expand this delta against that manifest. [Source census](evidence/cascaded-source-666781.json) · [Compiler changes](batches/cascaded-source-666781.delta.json).

The C declaration scanner can now follow chains of local type aliases such as `uint32_t` to their underlying C scalar before comparing signatures. One shared declaration keeps the original symbol, type and calling convention. The scan found **1,214 candidate occurrences across 66 archives**, up from 636 on the same inputs. The increase of 578 is an estimate. The source replay for `tc` merged 18 occurrences across four functions. Run `python3 -B scripts/rank_scalar_ffi.py CONTROL --alias-chains` for the ranking, then `python3 -B scripts/build_scalar_alias_chains.py --link CONTROL --ranking RANKING --output DIRECTORY` for offline cold builds and independent source replays. [Ranking and tc source evidence](evidence/transitive-scalar-ffi-ranking.json).

With the new IPRoute2 `tc` archive, the combined source census is **667,728 raw-pointer type occurrences** across all 499 names. Replaying the two cleanups in the same archive saves another 738 occurrences. The grouped link handles IPRoute2 engines and E2fsprogs engines in one executable. Baseline checks passed against GCC and Clang for all 21 IPRoute2 names (144 comparisons per compiler), GNU sed (30 each) and GNU patch (28 each). To restore this exact compiler selection, run `python3 -B scripts/archive_selection_delta.py expand batches/cascaded-source-668466.json batches/cascaded-source-667728.delta.json selection.json`. [Source census and baseline](evidence/cascaded-source-667728.json) · [Changed compiler input](batches/cascaded-source-667728.delta.json). For the next build, pass `--stronger-from COLD_BUILD_DIRECTORY` to `scripts/qualify_package_rebuilds.py`. It selects the highest removal count per archive with matching control and source hashes, replays the full census, relinks, and runs each changed package’s canonical command suites.

The latest 23-archive source replay counts **668,466 raw-pointer type occurrences** across the 499 names, or **598,714** when identical files count once. Compared with the 669,652 selection, Findutils removes another 1,014 and mke2fs another 172. The mke2fs executable passed 84 command cases under each canonical compiler and matched complete ext2, ext3 and ext4 image bytes. The combined selection still needs its own executable tests. [Source census](evidence/cascaded-source-668466.json) · [Compiler inputs](batches/cascaded-source-668466.json) · [mke2fs image and command comparisons](evidence/mke2fs-cascaded-multicall.json).

The curl scheme lookup and GNU diff edit-script builder also replay on the 23-archive candidate that already removes unused declarations. The parser changes remove another 45 and 16 raw-pointer type occurrences respectively from live code. To reproduce a package, run `python3 -B scripts/build_bounded_parser_layer.py --link CONTROL --selection batches/cascaded-source-669652.json --package PACKAGE` with `curl-8.23.0` or `diffutils-3.12`. Add `--output NEW_DIRECTORY` for an offline cold build. The grouped command suite checks both parsers against their canonical outputs again on the linked executable. [Per-package source evidence](evidence/bounded-parsers-on-declarations.json). The linked binary now has a verified compiler selection with **668,405 raw-pointer occurrences** across all 499 names. Its 23 archive receipts match the physical link. The rebuilt program passed 890 canonical package comparisons and all 185 parser command cases. [Multicall evidence](evidence/bounded-parsers-multicall-668405.json) · [884 dispatcher and 14,022 public differential cases](evidence/bounded-parsers-public-668405.json) · [Reproducible selection](batches/bounded-parsers-multicall-668405.json). The linked binary now has a verified compiler selection with **669,591 raw-pointer occurrences** across all 499 names. Its 23 archive receipts match the physical link. The rebuilt program passed 722 canonical package comparisons and all 185 parser command cases. [Multicall evidence](evidence/bounded-parsers-multicall-669591.json) · [Reproducible selection](batches/bounded-parsers-multicall-669591.json).

The next combined candidate has **669,652 raw-pointer type occurrences across all 499 applet names**, or 599,394 when identical source files count once. The compiler replay includes 11 byte-changing package archives and 12 byte-identical archive rebuilds. The 11-package executable is in link and command qualification. To restore the inputs, export the control for the 675,498 checkpoint and run `python3 -B scripts/qualify_unused_type_batch.py materialize CONTROL batches/cascaded-source-669652.json`. [Source-only census](evidence/cascaded-source-669652.json) · [Cold compiler selections](batches/cascaded-source-669652.json).

GNU patch's newer byte-identical archive retains both cleanups on the same compiler inputs: 144 unused layout pointer occurrences and 166 unused foreign pointer occurrences. The resulting ten-package selection has **675,498** raw-pointer occurrences and reproduces the tested archive hashes. Pass `--latest-foreign COLD_BUILD` to `scripts/qualify_projected_archives.py` to verify a refreshed archive against the latest source layers. [GNU patch compiler receipt](batches/refreshed-foreign-gnu-patch.json) · [Complete compiler census](evidence/ten-package-projected-675498.json).

GNU diff's normal and ed script builders now walk initialized change flags as bounded Rust slices. The adapter keeps GNU's existing change records and insertion order. The replacement removes 16 raw-pointer type occurrences and 16 pointer-offset operations from the selected analysis module. Each Linux compiler passed 105,438 comparisons of the complete ordered edit lists against the original GNU C functions. These include all pairs of change maps up to eight lines with the same number of matching lines, 4,096 longer randomized pairs and long insert-only and delete-only cases. Reproduce with `python3 -B tests/diff-script-runs/compare.py --cc gcc` or `--cc clang-18`. [Canonical comparisons](evidence/diff-bounded-script-runs.json) The rebuilt multicall passed all 81 script cases and the GNU Diffutils command suites against both compiler builds. [Physical link and commands](evidence/diff-bounded-script-multicall.json). · [Cold Linux archive and command baseline](evidence/diff-bounded-script-archive-and-baseline.json)

The ten-package executable passed **14,022 public differential cases**, **884 dispatcher checks** and **678 targeted canonical comparisons**. These reports share the same executable SHA-256 as the 677,416-pointer compiler selection. [Full public suite](evidence/ten-package-public-686133.json) · [Canonical comparisons](evidence/ten-package-unused-types-686133.json) · [Compiler census](evidence/ten-package-projected-677416.json).

Removing unused foreign declarations can leave generated C layout types without callers. Re-running the layout analysis on those exact intermediate source bytes found **10,304 further raw-pointer type occurrences in 12 archives**, including curl, ncurses, E2fsprogs and IPRoute2. This is a source ranking. Some layout removals overlap the ten-package build, so its count is tracked independently. [Per-archive source hashes and additional removals](evidence/layouts-after-foreign-684630.json)

The attr cold build independently reproduced 60 removed foreign pointer declarations and 140 further layout pointer occurrences. Its archive changed. The baseline passed 22 attr/getfattr/setfattr comparisons per compiler. [Archive and command baseline](evidence/attr-cascaded-declarations-archive.json)

The direct-rustc mke2fs build removed **678 pointer type occurrences**, including 172 in newly unused layouts. The baseline image test compares the complete 16 MiB image, stdout, stderr and status for ext2, ext3 and ext4 across GCC, Clang and both Rustbox entry points. [Cold archive and twelve baseline image runs](evidence/mke2fs-cascaded-archive-and-image-baseline.json). The rebuilt multicall passed the same filesystem image tests and the public E2fsprogs command suites against both compilers. [Candidate executable and results](evidence/mke2fs-cascaded-multicall.json).

Direct-rustc E2fsprogs engines can now be selected alongside Cargo packages with repeated `--replace` arguments to `scripts/qualify_package_rebuilds.py`. Their shared runtime is processed once and each engine's archive hash is recorded separately on the parent and candidate links. The attr/mke2fs compiler replay verifies 878 removals together. The E2fsprogs baseline verifies 28 canonical executable hashes and 84 command comparisons per compiler. [Mixed compiler inputs and E2fsprogs baseline](evidence/grouped-e2fs-cargo-baseline.json).

To cold-build positive candidates in descending order and resume after an interruption, run `python3 -B scripts/build_cascaded_declarations.py --link CONTROL --foreign FOREIGN_SELECTION --sweep RANKING.json --jobs 2 --output BUILD_DIRECTORY`. The sweep verifies each cached archive and writes successful and failed builds to `sweep.json`. To qualify changed package archives together, run `python3 -B scripts/qualify_package_rebuilds.py CONTROL PREVIOUS_PACKAGE_SELECTION LINK_LOG OUTPUT --replace ARCHIVE_DIRECTORY`. Add a `--replace` for each changed package. The runner verifies the complete physical link and every selected package's GCC and Clang command suite.

Run `python3 -B scripts/build_cascaded_declarations.py --link CONTROL --foreign FOREIGN_SELECTION --rank --jobs 2 --output RANKING.json` to rank every archive. Replace the ranking arguments with `--archive ARCHIVE --output NEW_DIRECTORY` for an isolated Linux cold build and independent source replay.

<!-- projected-stacked-count -->The ten-package Linux executable has a verified compiler selection with **672,188 raw-pointer type occurrences** across 499 names, or 607,495 when identical sources count once. [Full source census and tested executable SHA-256](evidence/ten-package-projected-672188.json).<!-- /projected-stacked-count -->

Shadow's cold Linux build combines the unused-type and unused foreign-declaration cleanups inside the same archive. The two edits remove **1,379** pointer occurrences and reproduce the archive used by the ten-package executable byte-for-byte. Both source hashes and the archive are pinned. [Shadow cold-build receipt](evidence/stacked-shadow-declarations.json)

To validate every shared archive in two selections, run `python3 -B scripts/build_stacked_declarations.py --all --link CONTROL --types TYPES_MANIFEST --foreign FOREIGN_MANIFEST --output DIRECTORY`. Each result names its cold-build directory. Supply verified directories to `scripts/qualify_projected_archives.py` with repeated `--stacked DIRECTORY` arguments. Its optional `--export NEW_DIRECTORY` writes the complete `release.json` and `selection.json` for materialization and relinking.

The curl scheme parser uses a bounded seven-byte buffer in place of six private raw-pointer callbacks. Its C entry point still accepts a byte pointer and length and returns the canonical descriptor. The replacement removes **45 raw-pointer type occurrences** from the selected module. GCC and Clang each passed **88,810 descriptor comparisons** covering all 30 schemes, case variants, every single-byte mutation, embedded NULs, ignored suffixes and invalid lengths. Reproduce with `python3 -B tests/curl-scheme-lookup.py --cc gcc` or `--cc clang`. These function tests are tracked separately from the full executable census. [Canonical comparison](evidence/curl-byte-scheme-canonical.json) · [Command baseline for both Rustbox entry points and both canonical builds](evidence/curl-byte-scheme-command-baseline.json) The replacement has also passed all 104 scheme cases through both multicall entry points and both canonical curl builds, plus 12 package comparisons per compiler. [Physical Linux link and command results](evidence/curl-byte-scheme-multicall.json).

The ten-package Linux executable has a verified selection with **681,312 raw-pointer type occurrences**, or **605,936** when identical compiler inputs count once. The recount covers all 499 applet names. It combines ten rebuilt packages with compiler-confirmed unused foreign declarations in seven other archives. Eight source-only updates connect the controls. Each archive retains the complete set of compiler inputs from its own build. The executable passed 678 canonical command comparisons and 884 dispatcher checks. [Compiler recount and executable identity](evidence/ten-package-projected-681312.json) A fresh Linux link of all 17 selected archives reproduced the entire tested executable byte-for-byte. [Fresh physical link](evidence/projected-681312-physical-link.json).

Reproduce the count in a configured build checkout with the pinned archive receipts and Linux executable:

```sh
python3 -B scripts/qualify_projected_archives.py \
  work/analysis/dsfield-pointer-rollup-691218/release.json \
  batches/ten-package-unused-types-686133.json evidence/ten-package-unused-types-686133.json \
  work/analysis/unused-types-ten-package/linked/rustbox \
  work/analysis/dsfield-pointer-rollup-691644/release.json \
  batches/current-foreign-declarations-685700.json evidence/current-foreign-declarations-685700.json \
  work/analysis/dsfield-pointer-rollup-688873/release.json work/analysis/projected-recount.json
```

The ten-package Linux build has **686,133 raw-pointer type occurrences** across the full selection. Findutils, Kmod, ncurses, Shadow and tar join curl, Gawk, grep, Diffutils and ACL. The linked executable passed 678 canonical command comparisons across GCC and Clang builds. [Link and tests](evidence/ten-package-unused-types-686133.json) · [884 dispatcher and 14,022 batch results](evidence/ten-package-public-686133.json) · [Compiler selection](batches/ten-package-unused-types-686133.json).

The grouped command harness checks Findutils, Kmod, ncurses, Shadow and GNU tar against their canonical GCC and Clang builds. It also checks all ten Zstd and LZ4 command names. The baseline passed 17 Zstd and 27 LZ4 cases per compiler. The Zstd test supplies upstream `zstdless` with the pinned Less pager. The grouped linker verified the expected 711 Zstd and 206 LZ4 private symbols before accepting the archives. [Compression command and linker baseline](evidence/compression-grouped-command-baseline.json). To speed up ncurses tests on Linux VMs, run `python3 scripts/unused_type_package_oracles.py` on the build host. It packs each installed terminal database into a single file. The harness verifies its [canonical checksum](evidence/ncurses-terminfo-snapshots.json) before extracting it into a private Linux directory.

The compiler replay of ten cold-built packages removes **5,085 raw-pointer type occurrences** from the 691,218 input selection. This gives **686,133** at the source-replay stage. The [ten-package compiler inputs](batches/ten-package-unused-types-source.json) include the original and rebuilt archive hashes for each package.

<!-- five-package-chain -->The five-package Linux executable has a verified selection with **673,952 raw-pointer type occurrences** across 499 applet names, or **594,425** when identical compiler inputs are counted once. This includes the later byte-identical archive builds and compiler-confirmed unused foreign declarations. [Recount and executable identity](evidence/five-package-chain-673952.json) · [Five-package compiler selection](batches/five-package-chain-selection-689046.json) · [Foreign-declaration selection](batches/current-foreign-declarations-673429.json).<!-- /five-package-chain -->

To restore the archives for a verified compiler selection, run `python3 scripts/qualify_unused_type_batch.py materialize RELEASE SELECTION` in the configured build checkout. The command checks existing artifacts, cold-builds missing ones in isolation, compares their hashes, and replays the complete compiler census. A fresh build of the `attr` archive reproduced both its archive bytes and its original compiler receipt.

<!-- five-and-foreign -->The five-package Linux executable now has a compiler selection with **676,766 raw-pointer type occurrences** after including 42 additional byte-identical archive rebuilds. Counting identical source files once gives **599,042**. [Complete recount and executable identity](evidence/five-package-and-foreign-676766.json) · [Additional compiler inputs](batches/current-foreign-declarations-676012.json).<!-- /five-and-foreign -->

The foreign-declaration sweep covers all 127 Rust archives in the 499-name multicall. Its source scan found 18,319 candidate raw-pointer type occurrences in 89 archives. The Linux compiler must confirm each edit. The queue includes 75 Cargo archives and 14 directly compiled E2fsprogs or IPRoute2 engines. Run the [batch driver](scripts/batch_current_foreign_declarations.py) with the selected release and an output directory to resume. [Per-archive ranking](evidence/current-foreign-declarations-ranking.json)

The newer compiler selection brings the same five-package executable to **689,806 raw-pointer type occurrences** across 499 applet names, or **605,552** when identical source files are counted once. The four additional archive builds reproduced their linked bytes and used separate inputs from the five rebuilt packages. [Recount and executable verification](evidence/five-package-unused-types-689806.json) · [Compiler selection](batches/five-package-unused-types-689806.json)

The combined curl, Gawk, grep, Diffutils and ACL build removes 1,838 raw-pointer type occurrences, bringing its compiler census from 691,945 to **690,107**. All 304 command comparisons passed against the canonical GCC and Clang builds. The two stripped executables matched outside the GNU build ID. [Link, tests and counts](evidence/five-package-unused-types-multicall.json) · [884 dispatcher and 14,022 batch checks](evidence/five-package-unused-types-public.json) · [Compiler selection](batches/five-package-unused-types.json)

<!-- current-foreign-pass -->The compiler-confirmed foreign-declaration pass removed 12,117 unused declarations containing **18,319 raw-pointer type occurrences** across 89 byte-identical archive rebuilds. Its complete compiler census is **673,325**, against the 691,644 baseline. [Executable and counts](evidence/current-foreign-declarations-673325.json) · [Compiler inputs and declaration ranges](batches/current-foreign-declarations-673325.json). The ranked Cargo sweep can be resumed with `python3 scripts/batch_current_foreign_declarations.py RELEASE OUTPUT_DIR`.<!-- /current-foreign-pass -->

The private foreign-declaration pass can check leading-underscore names that rustc ordinarily omits from its dead-code diagnostics. It temporarily renames single-use candidate identifiers without moving their byte offsets, asks rustc and the Rust syntax parser which private declarations are unused, then restores the original files before applying the selected ranges. Run `python3 tests/current-foreign-declarations.py` for the compiler regression and `python3 scripts/build_current_foreign_declarations.py --help` for the Linux archive build and replay.

To check several rebuilt packages in one executable, run `python3 scripts/qualify_unused_type_batch.py plan RELEASE OUTPUT PILOT_DIR ...` to replay the exact compiler inputs and recount raw-pointer types. Then run its `link RELEASE LINK_LOG OUTPUT RESULT_DIR` operation in the Linux build environment. It reproduces the complete control executable before substituting the selected archives in one link. The [curl, Gawk, grep, Diffutils and ACL selection](batches/five-package-unused-types.json) records the input hashes and cold-build receipts for a 1,838-occurrence reduction.

The unused C type scan found **14,439 candidate raw-pointer occurrences in 107 of 127 compiled Rust archives** on the 701,041 selection. It follows references among translated structs, unions and aliases, including cycles, and retains types referenced by compiled code, C function signatures, imports or macros. The largest candidates are ncurses (1,050), curl (936) and Kmod (919). Only byte-identical cold rebuilds can enter the shared executable count through this pass. Reproduce with `python3 -B scripts/rank_unused_c_types.py LINK`. [Full archive ranking](evidence/dsfield-unused-c-types-ranking.json)

The next combined compiler selection removed 42 more raw-pointer occurrences and retained the public-tested executable, leaving **688,210**. [Verified archive changes](evidence/dsfield-pointer-rollup-688210.json) This selection includes 1 cold-built archives with unused C type declarations removed.

The unused-type compiler sweep examined all 107 eligible archives. Of these, 60 were byte-identical after removing 4,871 pointer occurrences, 47 changed archive bytes, and 0 returned build or replay errors. [Complete sweep](evidence/dsfield-unused-c-types-sweep.json)

The next combined compiler selection removed 318 more raw-pointer occurrences and retained the public-tested executable, leaving **688,252**. [Verified archive changes](evidence/dsfield-pointer-rollup-688252.json) This selection includes 5 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 303 more raw-pointer occurrences and retained the public-tested executable, leaving **688,570**. [Verified archive changes](evidence/dsfield-pointer-rollup-688570.json) This selection includes 4 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 321 more raw-pointer occurrences and retained the public-tested executable, leaving **688,873**. [Verified archive changes](evidence/dsfield-pointer-rollup-688873.json) This selection includes 3 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 329 more raw-pointer occurrences and retained the public-tested executable, leaving **689,194**. [Verified archive changes](evidence/dsfield-pointer-rollup-689194.json) This selection includes 3 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 342 more raw-pointer occurrences and retained the public-tested executable, leaving **689,523**. [Verified archive changes](evidence/dsfield-pointer-rollup-689523.json) This selection includes 3 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 351 more raw-pointer occurrences and retained the public-tested executable, leaving **689,865**. [Verified archive changes](evidence/dsfield-pointer-rollup-689865.json) This selection includes 3 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 359 more raw-pointer occurrences and retained the public-tested executable, leaving **690,216**. [Verified archive changes](evidence/dsfield-pointer-rollup-690216.json) This selection includes 3 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 309 more raw-pointer occurrences and retained the public-tested executable, leaving **690,575**. [Verified archive changes](evidence/dsfield-pointer-rollup-690575.json) This selection includes 2 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 334 more raw-pointer occurrences and retained the public-tested executable, leaving **690,884**. [Verified archive changes](evidence/dsfield-pointer-rollup-690884.json) This selection includes 2 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 426 more raw-pointer occurrences and retained the public-tested executable, leaving **691,218**. [Verified archive changes](evidence/dsfield-pointer-rollup-691218.json) This selection includes 2 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 301 more raw-pointer occurrences and retained the public-tested executable, leaving **691,644**. [Verified archive changes](evidence/dsfield-pointer-rollup-691644.json) This selection includes 1 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 309 more raw-pointer occurrences and retained the public-tested executable, leaving **691,945**. [Verified archive changes](evidence/dsfield-pointer-rollup-691945.json) This selection includes 1 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 867 more raw-pointer occurrences and retained the public-tested executable, leaving **692,254**. [Verified archive changes](evidence/dsfield-pointer-rollup-692254.json)

The next combined compiler selection removed 330 more raw-pointer occurrences and retained the public-tested executable, leaving **693,121**. [Verified archive changes](evidence/dsfield-pointer-rollup-693121.json)

The next combined compiler selection removed 893 more raw-pointer occurrences and retained the public-tested executable, leaving **693,451**. [Verified archive changes](evidence/dsfield-pointer-rollup-693451.json)

The next combined compiler selection removed 539 more raw-pointer occurrences and retained the public-tested executable, leaving **694,344**. [Verified archive changes](evidence/dsfield-pointer-rollup-694344.json)

The next combined compiler selection removed 434 more raw-pointer occurrences and retained the public-tested executable, leaving **694,883**. [Verified archive changes](evidence/dsfield-pointer-rollup-694883.json) This selection includes 1 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 495 more raw-pointer occurrences and retained the public-tested executable, leaving **695,317**. [Verified archive changes](evidence/dsfield-pointer-rollup-695317.json)

The next combined compiler selection removed 343 more raw-pointer occurrences and retained the public-tested executable, leaving **695,812**. [Verified archive changes](evidence/dsfield-pointer-rollup-695812.json)

The next combined compiler selection removed 776 more raw-pointer occurrences and retained the public-tested executable, leaving **696,155**. [Verified archive changes](evidence/dsfield-pointer-rollup-696155.json)

The next combined compiler selection removed 795 more raw-pointer occurrences and retained the public-tested executable, leaving **696,931**. [Verified archive changes](evidence/dsfield-pointer-rollup-696931.json)

The next combined compiler selection removed 661 more raw-pointer occurrences and retained the public-tested executable, leaving **697,726**. [Verified archive changes](evidence/dsfield-pointer-rollup-697726.json)

The next combined compiler selection removed 312 more raw-pointer occurrences and retained the public-tested executable, leaving **698,387**. [Verified archive changes](evidence/dsfield-pointer-rollup-698387.json) This selection includes 4 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 537 more raw-pointer occurrences and retained the public-tested executable, leaving **698,699**. [Verified archive changes](evidence/dsfield-pointer-rollup-698699.json) This selection includes 1 cold-built archives with unused C type declarations removed.

The next combined compiler selection removed 741 more raw-pointer occurrences and retained the public-tested executable, leaving **699,236**. [Verified archive changes](evidence/dsfield-pointer-rollup-699236.json)

The next combined compiler selection removed 375 more raw-pointer occurrences and retained the public-tested executable, leaving **699,977**. [Verified archive changes](evidence/dsfield-pointer-rollup-699977.json)

The next combined compiler selection removed 689 more raw-pointer occurrences and retained the public-tested executable, leaving **700,352**. [Verified archive changes](evidence/dsfield-pointer-rollup-700352.json) · [Type selection and replacement](scripts/build_unused_c_types.py)

Kmod rebuilt after removing unused declarations containing 919 raw-pointer types. The complete candidate executable passed 100 comparisons across all seven Kmod names, using both invocation modes and both canonical C compilers. The stripped executables matched byte-for-byte across all 24,975,248 bytes except the 20 bytes of the GNU build ID. [Whole-file comparison](evidence/kmod-unused-c-types-build-id.json) The newer multicall selection also passed the 100 comparisons and matched outside the GNU build ID. [Second linked executable](evidence/dsfield-kmod-unused-types-current-link.json) · [Comparison script](scripts/compare_stripped_build_ids.py) The test used the c0e71f2883d5 multicall as its control. The 919 remain separate from the combined compiler count. [Kmod link and command comparisons](evidence/kmod-unused-c-types-multicall.json) · [Reproduce the link](scripts/preview_kmod_unused_types.py)

The ncurses unused-type trial removed 1,050 raw-pointer occurrences. The linked candidate passed 232 terminal-program and configuration-helper comparisons across both invocation modes and both canonical compilers. Only the GNU build ID differed in the stripped ELF. This trial remains separate from the combined count. [Full comparison](evidence/ncurses-unused-type-multicall.json)

To reproduce the unused-type sweep, set `link` to the release JSON used for the ranking. Each accepted archive must reproduce the parent archive bytes and the hashes of the compiler inputs. The final command recounts the combined selection and records its executable hash. To prioritize smaller crates, add `--package e2fsprogs-1.47.4 --max-compiler-sources 12` to the batch command and omit `--complete` when collecting a subset.

```sh
python3 -B scripts/rank_unused_c_types.py "$link" > ranking.json
python3 -B scripts/batch_closed_inlines.py "$link" ranking.json sweep --unused-c-types --jobs 2
python3 -B scripts/collect_closed_inlines.py "$link" ranking.json manifest.json summary.json sweep --unused-c-types --complete
python3 -B scripts/extend_pointer_selection.py "$link" recount --unused-c-types manifest.json --replace-weaker
```

Replaying the current compiler inputs identified 9,191 possible further raw-pointer type removals across 25 archives after accounting for existing scalar declarations and later layouts. Ten E2fsprogs rebuilds account for 5,859 of those. For ncurses, 1,367 shared declaration occurrences would replace a layout that already saves 500, giving a potential net reduction of 867. These are source projections pending archive verification. [Per-archive arithmetic](evidence/dsfield-scalar-upgrade-projection.json)

Compiling owned device groups and routing tables together removed 9,684 raw-pointer type occurrences in arpd, bridge, dcb, devlink, dpll, genl, ifstat, ip, lnstat, netshaper, nstat, rdma, rtacct, rtmon, ss, tc, tipc, vdpa. Each combined archive matched both canonical C compilers on both lookup suites and passed 12 Memcheck runs. These archives await a complete multicall relink. [Joint all archive tests](evidence/iproute2-joint-owned-group-table-all.json) The combined executable passed all 884 dispatcher and 14,022 batch tests. [Public suites](evidence/iproute2-joint-owned-group-table-all-multicall-public.json) The complete ELF passed device-group, route-table and DS-field public filters and its compiler inputs contain 692,928 raw-pointer type occurrences. [Executable comparison](evidence/iproute2-joint-owned-group-table-all-multicall.json) · [Compiler census](evidence/iproute2-joint-owned-group-table-all-multicall-census.json) · [Verified compiler count of 694,470](evidence/dsfield-combined-scalar-variadic-upgrades.json) · [Verified compiler count of 700,553](evidence/dsfield-cross-package-scalar-upgrades.json)

Compiling owned device groups and routing tables together removed 538 raw-pointer type occurrences in ip. Each combined archive matched both canonical C compilers on both lookup suites and passed 12 Memcheck runs. These archives await a complete multicall relink. [Joint ip archive tests](evidence/iproute2-joint-owned-group-table-ip.json) The complete ELF passed device-group, route-table and DS-field public filters and its compiler inputs contain 702,074 raw-pointer type occurrences. [Executable comparison](evidence/iproute2-joint-owned-group-table-ip-multicall.json) · [Compiler census](evidence/iproute2-joint-owned-group-table-ip-multicall-census.json)

The seven E2fsprogs archives built from at most 12 source files all matched their controls after unused-type removal. They cover 187 raw-pointer occurrences across chattr, e4crypt, filefrag, fsck, logsave, lsattr and mklost+found. The 698,699 selection already included filefrag’s 51. Adding the other six removed 136 and brought that compiler count to **698,563**. [Seven archive checks](evidence/e2fsprogs-small-unused-c-types.json) · [Whole-build count](evidence/dsfield-seven-small-e2fs.json)

Compiling owned device groups and routing tables together removed 538 raw-pointer type occurrences in dpll. Each combined archive matched both canonical C compilers on both lookup suites and passed 12 Memcheck runs. These archives await a complete multicall relink. [Joint dpll archive tests](evidence/iproute2-joint-owned-group-table-dpll.json) · [Reproduce the ranking](scripts/preview_scalar_ffi_upgrades.py)

On the mid-sweep source selection, the compatible declaration and layout changes left **702,950** raw-pointer type occurrences. Earlier compiler layers stayed fixed. [Optimized census](evidence/dsfield-optimized-mid-sweep.json)

The common compiler selection with 3 additional scalar-interface archives, 1 additional variadic-interface archives and 1 additional shared-layout archives has **703,380** raw-pointer type occurrences. Every selected archive retained its control bytes. [Combined procps-routing census](evidence/dsfield-joint-procps-routing.json)

The combined extended selection shares layouts in 8 byte-identical archives. Its compiler inputs contain **703,878** raw-pointer type occurrences. [Selected archives and census](evidence/dsfield-extended-leaf-sources.json)

The combined bridge-dumpe2fs selection shares layouts in 6 byte-identical archives. Its compiler inputs contain **703,950** raw-pointer type occurrences. [Selected archives and census](evidence/dsfield-bridge-dumpe2fs-leaf-sources.json)

The combined current selection shares layouts in 4 byte-identical archives. Its compiler inputs contain **704,010** raw-pointer type occurrences. [Selected archives and census](evidence/dsfield-current-leaf-sources.json)

With 2 byte-identical shared-layout archives, the compiler census is **704,265** on the joint IPRoute2 candidate. [Shared-layout next census](evidence/dsfield-next-leaf-recount.json)

The combined pkgconf selection shares layouts in 3 byte-identical archives. Its compiler inputs contain **704,340** raw-pointer type occurrences. [Selected archives and census](evidence/dsfield-pkgconf-leaf-sources.json)

Use `python3 -B scripts/prepare_leaf_layouts.py enroll LINK MANIFEST PILOT ...` to verify an identical-archive receipt against the current compiler inputs. Place `--shared-leaf-layouts MANIFEST` first in the ordinary multicall build command. For an older pilot on changed sources, `python3 -B scripts/refresh_leaf_layout_pilots.py LINK RANKING OUTPUT PRIOR ...` rebuilds the archive and compares the result with the current control.

Running `python3 -B scripts/preflight_variadic_ffi.py LINK RANKING` reproduced 2,751 removable type occurrences on the compiler-selected sources of all 106 archives. The report records the before and after source hashes for each archive. Cold archive comparisons determine which edits can enter the byte-identical multicall selection. [Source hashes for all 106 archives](evidence/rustbox-variadic-ffi-source-replay.json)

GNU tar's 21 version-control names and three backup globs now occupy two immutable byte strings in a candidate archive. The bounded traversal removes 56 raw-pointer type occurrences. Both canonical compilers, the cold control and the candidate produced identical archive bytes across 12 option profiles on 93 files, including non-UTF-8 names. The combined exclusion path passed Memcheck. [GNU tar archive tests](evidence/tar-exclusion-tables-pilot.json)

The GNU tar table tests are reproducible with `python3 -B scripts/test_tar_exclusion_tables.py` and `python3 -B scripts/test_tar_argmatch_tables.py`. Run them without arguments for the GCC/Clang baseline, then pass `--link LINK --pilot PILOT` to compare the translated control and candidate. Both GNU builds agreed on all 132 option cases, including 24 expected failures. [Canonical option results](evidence/tar-argmatch-canonical.json)

To build both tar rewrites in one archive, run `python3 -B scripts/build_tar_name_tables.py --link LINK --output PILOT`, then run `python3 -B scripts/test_tar_name_tables.py --link LINK --pilot PILOT`. The combined build checks that the rewrites edit disjoint compiler inputs and reruns both sets of behavior checks on the same candidate.

To replay a recovered group, run `python3 -B scripts/verify_closed_inline_recovery.py PARENT_LINK SELECTED_LINK ACTIVE_MANIFEST WHOLE_TRIAL SUBSET_TRIAL OUTPUT`. It checks both compiler receipts, matches the removed helpers against the original module list, and recounts the combined selection.

The first four verified archives remove 3,861 declarations on the tar baseline:
1,367 in E2fsck, 1,237 in debugfs, 1,011 in mke2fs and 246 in Shadow.
Replaying the E2fsck and mke2fs receipts together on the Bison candidate
reduced its full compiler-input count from 754,547 to 752,169. Counting
each distinct source file once gave 544,237, up from 531,898. Removing
helpers in two engines left distinct versions of previously identical files
in the other engines. [Four archive receipts](evidence/rustbox-closed-inline-checkpoint.json)
[Cross-release inventory](evidence/rustbox-closed-inline-bison-rebase.json)

The next checkpoint qualifies 11,276 declarations in 4,871 private helpers across 15 byte-identical archives on the tar baseline. This includes the first four verified archives. [Per-archive counts](evidence/closed-inline-first-ten-thousand.json) [Reproducible source selection](batches/multicall-closed-inline-first-ten-thousand.json)

The file compression candidate matches all 15 canonical compression methods using bounded byte slices. It removes 37 raw-pointer type occurrences and 12 unchecked pointer offsets from the complete file archive. Each canonical compiler agreed on 988,678 header comparisons and 174 public command cases. The gzip decompression path passed Memcheck. [Archive and command checks](evidence/file-borrowed-compression-headers.json) The complete candidate multicall also passed 696 comparisons against both canonical compilers through its file applet and subcommand. [Full Linux link and command results](evidence/file-compression-header-multicall.json)


The multicall linker accepts `--closed-inlines MANIFEST`. To make a manifest
from independently replayed batches, run `scripts/collect_closed_inlines.py`
with the release, ranking, output manifest, output summary and batch directories.
Add `--complete` to require a result for every ranked archive. Enrollment
reconstructs the preceding substitutions and checks the change in each
package's pointer types, raw borrows, pointer conversions and slice creation.
The linker verifies the selected archive hashes and their compiler receipts.

For an archive whose bytes changed, `scripts/recover_closed_inlines.py LINK
WHOLE_PILOT OUTPUT` tests smaller groups of modules. Each accepted group is built
together with the modules already accepted. A resumed search checks the saved
compiler sites and archive hashes before reusing a completed trial.


To reproduce one archive, use the archive path recorded in its receipt.
The batch runner checks each completed pilot again when resumed and saves
verified counts to `results.json` after each archive.

```sh
link=work/analysis/tar-timestamps-final/release.json
archive=$(python3 -c 'import json; print(json.load(open("evidence/e2fsck-closed-inline-groups.json"))["archive"])')
python3 -B scripts/build_closed_inlines.py --link "$link" --archive "$archive" --output work/analysis/e2fsck-closed-inline-pilot
python3 -B scripts/build_closed_inlines.py --link "$link" --replay work/analysis/e2fsck-closed-inline-pilot
python3 -B scripts/batch_closed_inlines.py "$link" evidence/rustbox-closed-inline-candidates.json work/analysis/e2fs-ip-closed-inlines --package e2fsprogs-1.47.4 --package iproute2-7.3.0
```

A second pass can find functions whose only remaining callers disappeared in
the first pass. To prioritize builds, rank only functions that became newly
unreferenced in their source files. The first ranking estimated 1,144 candidates
across 14 of the 25 single-crate package archives. Each selected archive still
requires fresh compiler diagnostics, an offline rebuild, matching archive
bytes and an independent replay of both edits from the original sources.

```sh
link=work/analysis/rustbox-multicall-link.json
python3 -B scripts/check_next_inline_layer.py "$link" --rank
archive=work/analysis/xz-5.8.4/translations/c2rust-0.22.1/xz-5.8.4-stable/target/release/libxz_5_8_4_normalized_audit.a
python3 -B scripts/check_next_inline_layer.py "$link" "$archive" work/analysis/xz-next-layer.json
```

To rebuild the candidates in parallel, run the batch checker against a saved
link report. It records a log and result for each archive. Each successful
cleanup with at least one removal installs the recompiled archive and a
content-addressed receipt next to it. The Linux build selects receipts from
`batches/multicall-second-inline-proofs.json` and reproduces a missing receipt
from the original sources and the first cleanup. The inventory replays both
layers in order and checks each intermediate file digest.

```sh
python3 -B scripts/batch_next_inline_layers.py "$link" --jobs 3
python3 -B scripts/check_next_inline_layer.py "$link" --rank --grouped
python3 -B scripts/batch_next_inline_layers.py "$link" --grouped --limit 2 --jobs 2
```

To enroll completed batches, pass their `results.json` files to
`scripts/prepare_second_inline_layers.py --from-link "$link" --enroll-results`.
It verifies each receipt against the original release before writing the manifest.
For an interrupted archive, repeat the batch command with `--archive PATH`
and pass both result files to enrollment. Every requested archive must have
a verified result, and overlapping successful results must agree. The
disposable Cargo builds hide the host Git index so a concurrent commit
cannot interrupt package fingerprinting.
Run the multicall build and the previous-to-current inventory comparison above
to record the production count. Package suites can also run on partial selections
while other archives compile. To combine their results, run
`python3 -B scripts/verify_inline_replays.py PREVIOUS FINAL --replay SELECTION RESULTS`
and repeat `--replay` for each group. This checks the binary hash, both link reports
and coverage of every changed archive in each package.

The second pass checked 16 archives. It removed 1,789 private helpers and
5,459 raw-pointer type occurrences across 530 compiler-selected source entries
in 15 archives. The source files shrank by 724,266 bytes. All 14 affected
package suites passed on the final ELF digest, as recorded in
`evidence/rustbox-second-inline-replays.json`. All 884 dispatcher comparisons
passed. The live IPRoute2 replay matched canonical bridge on 259 records and
the kernel monitor matched two add and two delete notifications. The executable
and link map retained their previous hashes. GNU M4 had no
eligible second-pass helper. GNU gzip had also yielded zero in its prior
experiment.

| Archive | Additional private helpers removed | Additional raw-pointer type occurrences removed |
|---|---:|---:|
| bison-3.8.2 | 157 | 231 |
| diffutils-3.12 | 10 | 10 |
| findutils-4.10.0 | 11 | 2 |
| gawk-5.4.0 | 41 | 295 |
| grep-3.12 | 37 | 8 |
| iproute2-7.3.0 (ip) | 261 | 1,044 |
| iproute2-7.3.0 (tc) | 362 | 1,448 |
| kmod-34.3 | 33 | 33 |
| m4-1.4.21 | 0 | 0 |
| patch-2.8 | 1 | 2 |
| pkgconf-3.0.11 | 117 | 199 |
| sed-4.10 | 18 | 8 |
| shadow-4.20.4 | 75 | 285 |
| tar-1.35 | 11 | 33 |
| xz-5.8.4 | 569 | 1,753 |
| zstd-1.5.7 | 86 | 108 |
| **Total** | **1,789** | **5,459** |

Counting each distinct file once rose from 744,397 to 746,529 occurrences.
Sixteen groups of formerly identical IPRoute2 files now have separate source
variants. For example, `ip` and `tc` removed additional helpers from
`src/lib/ll_addr.rs` while `arpd` retains its earlier version. The inventory
across all 4,908 linked source entries fell by 5,459.

The grouped second pass checked 43 more engines. It removed 833 private
helpers containing 3,256 raw-pointer type occurrences from 234 source entries,
saving 424,242 source bytes. The initial ranking estimated 1,482 possible
helpers. The compiler and whole-archive comparisons determined which removals
entered the release.

| Package | Engines | Private helpers removed | Raw-pointer type occurrences removed |
|---|---:|---:|---:|
| IPRoute2 | 15 | 774 | 3,089 |
| GNU Inetutils | 26 | 38 | 116 |
| E2fsprogs | 2 | 21 | 51 |

All three package suites passed on the release ELF, including 66 IPRoute2,
133 GNU Inetutils and 112 E2fsprogs comparisons. All 884 dispatcher checks
passed. The live bridge replay matched 259 nested records, two adds and two
deletes. The executable, its stripped
form and its link map reproduced their previous hashes. The package replay
record is in `evidence/rustbox-grouped-second-inline-replays.json`.

The linked E2fsprogs declaration cleanup removed 24,724 unused declarations
from 937 source entries. This eliminated 16,616 raw-pointer type occurrences
and 2,585,798 source bytes. All 13 engines reproduced their complete archives
with compact source removal. See `evidence/rustbox-e2fsprogs-declaration-replays.json`
for the E2fsprogs suite and its release hashes.

| E2fsprogs engine | Unused declarations removed | Raw-pointer type occurrences removed |
|---|---:|---:|
| badblocks | 1,533 | 1,011 |
| debugfs | 2,792 | 1,979 |
| dumpe2fs | 1,651 | 1,145 |
| e2freefrag | 1,472 | 979 |
| e2fsck | 2,997 | 1,972 |
| e2image | 1,687 | 1,111 |
| e2initrd_helper | 1,540 | 1,021 |
| e2undo | 1,533 | 1,018 |
| e4defrag | 1,470 | 970 |
| fuse2fs | 1,666 | 1,107 |
| mke2fs | 2,315 | 1,568 |
| resize2fs | 1,989 | 1,311 |
| tune2fs | 2,079 | 1,424 |
| **Total** | **24,724** | **16,616** |

The original E2fsprogs `badblocks` experiment removed 1,533 unused C
declarations across 55 files. This eliminated 1,011 raw-pointer type
occurrences and 160,356 source bytes in the trial. Both builds reproduced
the complete release archive. Four comparisons with canonical E2fsprogs
matched exit status and output and preserved the input image. The production
table includes these `badblocks` removals once, within the 13-engine total.
See `evidence/badblocks-foreign-declarations-trial.json` for the hashes.

To repeat the trial, build the selector and run it against the current link.
It matches private foreign functions and statics to compiler diagnostics by
name and byte offset. It requires a single use of the identifier in its
leaf module and skips attributed declarations and attributed extern blocks.

```sh
scripts/build_private_inline_tool.sh
RUSTBOX_TOOL_IMAGE=rustbox-e2fsprogs:2026-11-24 scripts/run_tool.sh \
  python3 -B tests/foreign-declarations.py work/analysis/private-inlines-linux/release/foreign-declarations
RUSTBOX_TOOL_IMAGE=rustbox-e2fsprogs:2026-11-24 scripts/run_tool.sh \
  python3 -B scripts/check_badblocks_foreign_declarations.py work/analysis/rustbox-multicall-link.json
```

To check the same transformation across the staged E2fsprogs engines, run the
following command with a new output directory. Each archive must first rebuild
from its released compiler inputs and earlier cleanup receipts. The candidate
must then reproduce the same archive hash and compiler input list.

```sh
RUSTBOX_TOOL_IMAGE=rustbox-e2fsprogs:2026-11-24 scripts/run_tool.sh \
  python3 -B scripts/e2fsprogs_foreign_declarations.py \
  work/analysis/rustbox-multicall-link.json work/analysis/e2fs-declaration-results --jobs 3
```

The output directory holds a receipt selection for each successful engine.
The complete `manifest.json` can be installed as
`batches/e2fsprogs-foreign-declarations.json`. During the production link,
a missing receipt is rebuilt from its pinned parents and must reproduce its
recorded hash. The linked inventory independently replays the source changes
and checks the count of declarations, pointer types and bytes removed.

Run `python3 -B scripts/rank_foreign_declarations.py work/analysis/rustbox-multicall-link.json`
to rank the remaining engine archives. It reads the compiler-selected sources
after applying the linked receipts, counts candidate pointer types in each
archive and analyzes identical file contents once. The text scan recognizes
generated declarations whose names appear once in a leaf module. Its counts
are estimates. A removal still needs a fresh rustc diagnostic, an exact syntax
match, a clean rebuild and a matching full archive.

The ranking after the 13-engine release flags 81,652 pointer types in 46,220
possible declarations across the 127 archives. For calibration, the same scan
flagged 22,158 pointer types in the 13 E2fsprogs engines before their cleanup.
The verified removal was 16,616. After the following three Cargo archives,
the scan flagged 66,333 pointer types. Following the 12-archive batch below,
the scan flagged 43,736 pointer types in 25,533 possible declarations.
After checking the remaining ranked Cargo archives and the staged IPRoute2
bridge, the scan flags 21,022 types in 13,500 potential declarations.
Every archive with a positive estimate now has a compiler-checked selection. See
`evidence/rustbox-foreign-declaration-candidates.json` for the current paths
and link-report hash.

The next production batch removed 7,688 private declarations containing
15,319 raw-pointer types from 474 source entries. It saved 1,150,651 bytes of
generated Rust source. A fresh build reproduced all three trial receipts and
the release archives. See `evidence/rustbox-cargo-declaration-replays.json`
for the package tests.

| Cargo engine | Unused declarations removed | Raw-pointer type occurrences removed |
|---|---:|---:|
| IPRoute2 tc | 2,903 | 5,724 |
| IPRoute2 ip | 2,452 | 4,915 |
| ncurses | 2,333 | 4,680 |

The following 12 archives removed 13,017 private declarations from 1,254
compiler-selected source entries. They contained 22,617 raw-pointer types
and occupied 1,411,276 source bytes. Each compiler run reproduced its complete
release archive. All 11 affected packages met their recorded regression criteria,
and all 884 multicall dispatch comparisons passed. The live IPRoute2 bridge
replay matched 259 records and four notifications. The GNU Awk upstream suite
retains its documented QEMU persistent-memory exception.
See `evidence/rustbox-twelve-cargo-declaration-replays.json` for package coverage.

| Package or engine | Unused declarations removed | Raw-pointer type occurrences removed |
|---|---:|---:|
| acl-2.4.0 | 528 | 1,007 |
| bison-3.8.2 | 993 | 1,993 |
| curl-8.23.0 | 1,925 | 3,554 |
| diffutils-3.12 | 1,144 | 1,625 |
| findutils-4.10.0 | 1,212 | 1,786 |
| gawk-5.4.0 | 489 | 916 |
| grep-3.12 | 1,102 | 1,376 |
| iproute2-7.3.0 (dcb) | 586 | 1,154 |
| iproute2-7.3.0 (rdma) | 828 | 1,628 |
| shadow-4.20.4 | 1,217 | 2,229 |
| tar-1.35 | 1,069 | 1,722 |
| xz-5.8.4 | 1,924 | 3,627 |
| **Total** | **13,017** | **22,617** |

The next release checked 60 ranked Cargo archives and the separately staged
IPRoute2 `bridge`. Across 61 nonempty archive selections the compiler verified
12,053 unused declarations. Removing them eliminated 22,736 raw-pointer
type occurrences and 1,495,382 generated source bytes. Every resulting archive,
the final multicall ELF and the link map matched the preceding release
byte-for-byte. All 17 affected package suites and 884 dispatch checks passed.
The filesystem image checks and live IPRoute2 bridge replay also passed.
See `evidence/rustbox-remaining-declaration-replays.json` for package coverage
and `evidence/rustbox-linked-pointers.json` for individual archive counts.

| Package | Archives | Unused declarations removed | Raw-pointer type occurrences removed |
|---|---:|---:|---:|
| attr-2.6.0 | 1 | 94 | 200 |
| bc-1.08.2 | 1 | 126 | 240 |
| e2fsprogs-1.47.4 | 7 | 237 | 287 |
| file-5.48 | 1 | 169 | 294 |
| flex-2.6.4 | 1 | 153 | 294 |
| gzip-1.14 | 1 | 245 | 459 |
| inetutils-2.8 | 26 | 4,326 | 7,763 |
| iproute2-7.3.0 | 14 | 4,373 | 8,640 |
| kmod-34.3 | 1 | 218 | 376 |
| less-710 | 1 | 288 | 539 |
| lz4-1.11.1 | 1 | 59 | 137 |
| m4-1.4.21 | 1 | 132 | 288 |
| patch-2.8 | 1 | 336 | 710 |
| pkgconf-3.0.11 | 1 | 345 | 642 |
| procps-ng-4.0.7 | 1 | 372 | 700 |
| sed-4.10 | 1 | 516 | 1,036 |
| zstd-1.5.7 | 1 | 64 | 131 |
| **Total** | **61** | **12,053** | **22,736** |

IPRoute2 `bridge` has a separate rustc build. Its declaration trial uses the
production bridge compiler arguments and the same remapped source path.
Run the following inside the local multicall Linux build environment. The
resulting manifest can be pinned in
`batches/iproute2-bridge-foreign-declarations.json` after verification.

```sh
python3 -B scripts/e2fsprogs_foreign_declarations.py work/analysis/rustbox-multicall-link.json work/analysis/bridge-declaration-trial --bridge
```

For a Cargo archive, take its full path from that ranking and run a trial
against the same link. The trial restages earlier helper removals in order,
then rebuilds a control and a candidate at the original Linux compiler paths.
Use a new report filename for each run.

```sh
link=work/analysis/rustbox-multicall-link.json
archive=work/analysis/iproute2-7.3.0/program-translations/cargo-target/tc/release/libtc_audit.a
python3 -B scripts/check_cargo_foreign_declarations.py "$link" "$archive" work/analysis/tc-declarations.json --publish
python3 -B scripts/check_cargo_foreign_declarations.py "$link" --enroll work/analysis/tc-declarations.json
scripts/build_rustbox_multicall.sh
```

Enrollment accepts several report paths. It checks the archive and both
earlier receipt selections. The release build reproduces a missing receipt
from scratch and requires its exact hash before linking.

For a group of engines, generate the ranking from the release you intend to
use. The batch skips already enrolled archives and stores a compiler log and
a verified report for each engine. If interrupted, repeat the batch command
with `--resume` and the same inputs. It checks the archive and the published
receipt before reusing a successful report.

```sh
link=work/analysis/rustbox-multicall-link.json
rank=work/analysis/cargo-declaration-ranking.json
batch=work/analysis/cargo-declaration-batch
python3 -B scripts/rank_foreign_declarations.py "$link" > "$rank"
python3 -B scripts/batch_cargo_foreign_declarations.py "$link" "$rank" "$batch" --limit 12 --jobs 3 &&
  python3 -B scripts/check_cargo_foreign_declarations.py "$link" --enroll "$batch"/reports/*.json
```

After enrollment, `scripts/verify_declaration_release.py` can run the full
release check. Give it a saved copy of the current unstripped Linux executable
and a new output directory. It snapshots the old link report, runs independent
package suites against the hash-pinned ELF during the build, and waits for the
build to finish before starting timing-sensitive suites. It compares every
link-report field, independently inventories both source selections, replays
the dispatcher and refreshes the multicall summaries. If a package suite
already finished on a partial selection, pass `--replay SELECTION RESULTS`.
It can cover that package only when the ELF hash and all of its changed
archive selections match the final release.

```sh
python3 -B scripts/verify_declaration_release.py /absolute/path/to/saved/rustbox work/analysis/verified-declaration-release
```

The default build removes 9,189 unused private helper definitions and 18,487
raw-pointer type occurrences from 606 GNU Inetutils source entries. The
25 engines using compact removal account for all 3,148,896 source bytes saved.
Run `scripts/test_inetutils_multicall.sh` to replay 133 comparisons with GNU
Inetutils across the 26 public commands and check each command’s `--version`
path under Valgrind.

In Inetutils `ifconfig`, the compact form changed generated symbol names in
three object files. Preserving byte offsets removed all 467 selected helper
definitions and 933 raw-pointer type occurrences across 29 files. It reproduced
the original archive SHA-256 `7f71416e28b6c193c2c902568dbc524a518e85517094ba30f1ff16c2f899202b`.
The source files retain their original byte lengths. Run
`python3 -B tests/cargo-inline-provenance.py` to check that older receipts
require their exact inputs and source layout.

The IPRoute2 7.3.0 pilot replaces `parse_rtattr_flags` in a disposable
`bridge` build. The shared generated `libnetlink.rs` occurs in 18 engine
crates. The safe walker in `compat/iproute2/rtattr.rs` applies the type mask,
keeps the first match and advances by the aligned attribute length. Its ABI
adapter accesses the two header fields individually so callers can supply
buffers containing uninitialized payload or padding bytes.

Run `scripts/test_iproute2_rtattr.sh` after building the IPRoute2 oracle and
program translations. It compares 14,285 cases against the pinned C build
under Valgrind Memcheck, including returned pointers, table initialization,
signed residuals and exact diagnostic bytes. A saved forwarding database
(FDB) replay exercises the candidate through `bridge monitor file` under
Memcheck and Callgrind.

The pinned source has four paths into the top-level FDB attribute walker.
On a nonzero residual its diagnostic reads a two-byte length field. The
length advertised in the message and the number of initialized bytes in its
owner's buffer are separate quantities.

| FDB path | Buffer owner in IPRoute2 7.3.0 | Pilot coverage |
|---|---|---|
| Saved monitor file | `rtnl_from_file` reads aligned records into a reusable buffer | The pilot provides initialized storage through the final diagnostic field. |
| Live monitor | `rtnl_listen` dispatches records at aligned offsets in a received datagram | The pilot uses the same initialized buffer as file replay and still offers exactly 16 KiB to `recvmsg`. |
| FDB dump | `rtnl_recvmsg` allocates the datagram and `rtnl_dump_filter_l` iterates messages within the received length | The receiver initializes through the aligned end plus the diagnostic field. The public FDB dump matched canonical output under Memcheck. |
| Single FDB reply | `rtnl_talk` returns the owned receive buffer to `fdb_get` | The same initialized suffix travels with the allocation. The public single-entry query matched canonical output under Memcheck. |

For both monitor paths, `compat/iproute2/monitor_buffer.rs` keeps the
16,384-byte wire limit and reserves two initialized bytes beyond it in the
same aligned array. For a top-level FDB message, the first attribute starts
at byte 28. Every accepted attribute starts on a four-byte boundary and fits
in the remaining logical length, so its aligned end is at most the rounded-up
message end. The test checks the bound for each accepted FDB length from 28
through 16,384 and checks the final cursor at every possible aligned live
record start. Canonical and candidate commands also replay small, full-size
and small records in sequence and compare rejection of a 16,388-byte record.
The nested attribute handlers and other engines still require their own
caller checks before rollout to the default multicall.

The live test sends the same datagrams over local `NETLINK_USERSOCK` sockets
to the canonical and translated listeners. It checks FDB event order, the
exact truncation diagnostic, and continued dispatch on the following datagram.
Memcheck and Callgrind run on the translated listener and FDB printer.
Run `scripts/test_iproute2_rtattr.sh --kernel-events` to also compare both
public `bridge monitor fdb` commands on kernel-generated add and delete
events. This option gives the temporary container `NET_ADMIN` in its own
network namespace so it can create a test bridge and compare the public
`bridge fdb show` and `bridge fdb get` commands against the same entry.

For heap receives, the pilot keeps the upstream 32 KiB minimum and the
wire capacity passed to `recvmsg`. It reserves space through the next
four-byte boundary plus a two-byte field. After a successful receive, it
initializes only the two to five bytes following the actual payload. The
receiver frees the allocation on a receive error. A caller that requests
the buffer takes ownership and frees it after use.
Ten socket cases check payload bytes, advertised capacity and the initialized
suffix under Memcheck, covering short receives and all four length residues
above the allocation minimum.

The isolated zlib 1.4 library checkpoint uses its signed release, independent GCC
and Clang builds, 18-case upstream CTest suite, sanitizer and Valgrind gates,
111-symbol ABI comparison, and reviewed static-analysis findings are recorded
in `evidence/zlib-1.4-oracle.json`.  Zlib then passes a narrow Coccinelle
normalization with independent GCC, Clang,
sanitizer, Valgrind, upstream-test, symbol, and Libabigail gates in
`evidence/zlib-1.4-normalization.json`.  The full
15-file C2Rust preserve-unused audit has no translation holes and compiles
without generated Rust repairs; its hashes and unsafe/raw-pointer inventory
are in `evidence/zlib-1.4-c2rust-audit.json`.  The isolated stable Rust library
passes 98 canonical differential comparisons, cross-decompression, upstream
`example` and exhaustive `infcover`, malformed streams, and Valgrind; final
shared/static multicall linkage is deliberately deferred.  Stable evidence is
in `evidence/zlib-1.4-c2rust.json`.

GNU M4 1.4.21 is pinned from its signed canonical release.  Independent GCC
and Clang builds each pass all 382 bundled gnulib cases and the 242 numbered
language checks plus stack-overflow check; ASan/UBSan and Valgrind gates are
recorded in `evidence/m4-1.4.21-oracle.json`.  Its exact linked production
slice is 192 C sources, including 11 M4 application sources.  Cppcheck, GCC
`-fanalyzer`, Clang analyzer/tidy, and Flawfinder results and their review are
recorded in `evidence/m4-1.4.21-static-analysis.json`.  Deterministic C
normalization changes only `src/m4.c`, exporting `rustbox_m4_main` while
retaining the standalone `main` wrapper.  Both compiler suites and Valgrind
remain clean in `evidence/m4-1.4.21-normalization.json`.  C2Rust translation is
complete for all 11 application sources: both the untouched audit output and
the mechanically modernized Rust 1.99 crate compile without translation holes,
and export `rustbox_m4_main` exactly once.  Its hashes and current
raw-pointer/`unsafe` inventory are recorded in
`evidence/m4-1.4.21-c2rust.json`; normalized gnulib linkage and canonical
differential parity are complete in `evidence/m4-1.4.21-hybrid.json`.  The
hybrid passes all 242 numbered language checks, the stack-overflow check, 108
additional exact differential comparisons, and Valgrind.  Its linked stripped
artifact is 531,000 bytes with 375,330 bytes of `.text`; the 23.7 MB Rust
static archive is intermediate linker inventory, not the release footprint.
M4 is integrated into the single Rustbox binary with 436 configured gnulib
support symbols privately namespaced.  It increases the stripped multicall by
193,504 bytes, from 5,094,096 to 5,287,600 bytes, and passes its entire parity
suite through multicall dispatch.

Pkgconf 3.0.11 is pinned to its canonical verified signed tag.  Independent
static GCC and Clang builds each pass all 32 upstream tests without skips;
the shared ASan/UBSan build passes 33, including the extra allocation-failure
case, and the complete 32-test static suite passes under Valgrind.  Its four
installed executables, `pkg-config` compatibility alias, exact 35-source
production closure, and 176-symbol static-library ABI are recorded in
`evidence/pkgconf-3.0.11-oracle.json`.  Cppcheck, GCC `-fanalyzer`, Clang
analyzer/tidy, Flawfinder, and Sparse cover that exact production closure;
their complete results and reviewed non-blocking findings are recorded in
`evidence/pkgconf-3.0.11-static-analysis.json`.  Deterministic normalization
exports four conditional multicall entrypoints and makes two equivalent
boolean disjunctions explicit for static-analysis and C2Rust compatibility.
Both compiler suites, ASan/UBSan, all 32
Valgrind tests, public help/version bytes, and the 176-symbol library ABI
remain at canonical parity in `evidence/pkgconf-3.0.11-normalization.json`.
C2Rust translation covers the exact 35-source production closure with unused
functions preserved.  The untouched audit output and mechanically modernized
stable crate compile without translation holes or generated-Rust repairs and
export all four multicall entrypoints exactly once; hashes and the deferred
raw-pointer/unsafe inventory are in `evidence/pkgconf-3.0.11-c2rust.json`.
The complete Rust archive then passes all 32 upstream suites: 429 CLI fixture
checks, 223 API checks relinked unchanged against Rust, and both allocation-
failure fuzz replays.  Fifty-five additional exact differential comparisons
and six Valgrind smokes pass.  The four-tool hybrid is 521,560 bytes stripped
(509 KiB), versus 490,848 bytes for the four separate canonical executables;
full parity and size evidence are in `evidence/pkgconf-3.0.11-hybrid.json`.
Pkgconf is integrated into Rustbox under five public names.  It increases the
stripped multicall by 201,024 bytes, from 5,287,600 to 5,488,624 bytes.  The
resulting 267-name executable passes all 534 dispatcher comparisons, the full
14,022-case Coreutils/util-linux replay, the complete M4 replay, and pkgconf's
429 CLI fixture checks, 55 exact differential comparisons, and Valgrind.

File 5.48 is pinned to its canonical signed release.  Independent GCC and
Clang builds enable builtin ELF/core handling, zlib, bzip2, xz, zstd, lzip,
seccomp, and Landlock; lrzip is the only unavailable optional backend.  Each
compiler build and the ASan/UBSan build passes all 83 upstream fixtures.  The
two canonical executables agree exactly across 174 additional CLI cases, their
compiled magic databases are byte-identical, their 126 defined libmagic global
symbols match, and Valgrind is clean.  The exact 25-source production closure
and all hashes are recorded in `evidence/file-5.48-oracle.json`.  Compression
and sandbox shared libraries are oracle-only dependencies: Rustbox must
replace or statically integrate them before the no-external-library release
gate.
The exact production closure has also been checked with Cppcheck, GCC
`-fanalyzer`, Clang analyzer/tidy, Flawfinder, and Sparse.  One actionable
hardening site initializes an otherwise parser-constrained operation result;
the remaining findings are reviewed union/endian idioms, generic Annex K
advice, modernization warnings, null spellings, or lexical-risk inventory.
The complete logs, counts, and review are pinned in
`evidence/file-5.48-static-analysis.json`.
Deterministic normalization changes only `src/apprentice.c`, `src/file.c`,
and `src/softmagic.c`: an exact rewrite exports `rustbox_file_main`, a
Coccinelle semantic patch gives invalid operation encodings a deterministic
identity fallback, and exact compatibility rewrites spell IEEE comparisons
portably and prevent C2Rust from lifting function-local names into collisions.
GCC, Clang, and ASan/UBSan each pass all 83 fixtures;
both compiler variants remain exact against their canonical binaries across
174 cases each, libmagic's 126-symbol surface and both compiled magic
databases are unchanged, and Valgrind is clean.  The complete transformation
and parity evidence is in `evidence/file-5.48-normalization.json`.
C2Rust covers the exact 25-source production closure with unused functions
preserved.  The untouched audit output and mechanically modernized stable
crate compile without translation holes or generated-Rust repairs, and the
archive exports `rustbox_file_main` exactly once.  Source hashes and the
deferred raw-pointer/unsafe inventory are in
`evidence/file-5.48-c2rust.json`.  The translated archive passes all 83
upstream libmagic fixtures, 174 exact CLI differential cases, and Valgrind.
The linked executable is 497 KiB stripped (the 23 MiB static archive is only
pre-link inventory), versus 184 KiB for canonical File; complete parity,
linkage, and size evidence is in `evidence/file-5.48-hybrid.json`.
File is integrated into the unified Rustbox dispatcher with its entire
libmagic/internal C surface privately namespaced, so util-linux `more` keeps
its own canonical libmagic behavior.  Its 268-name integration checkpoint was
5,668,624 bytes stripped, a 180,000-byte increase over the prior build, and
passes all 536 dispatcher comparisons, the full 14,022-case Coreutils and
util-linux replay, the complete M4 and pkgconf replays, File's 174 exact CLI
comparisons, and Valgrind.

GNU patch’s help candidate stores the 65 canonical lines in 2,907 bytes and
walks bounded, NUL-terminated slices. It removes a 66-entry static pointer
array, its raw traversal cursor and eight explicit pointer type occurrences.
The 18 blank lines and the tab in the backup-style description matched the
canonical help bytes. GCC, Clang, the parent and the rebuilt archive agreed
on help, invalid options and writes to a full device in 20 locales. Four
Memcheck runs passed. Reproduce the 69 compiler inputs with
`scripts/build_patch_help_catalog.py --prepare-parent LINK` and replay or
cold-build against that saved parent. [GNU patch archive results](evidence/patch-packed-help-archive.json)

The full 499-name executable passed 112 file comparisons across both dispatch modes and both canonical compilers. Each mode also reproduced the canonical upstream outcome of 47 passes and two expected failures, including a pass for the ed-style fixture. The candidate measured 24,961,776 bytes stripped. [Results](evidence/patch-packed-help-multicall.json)

The same transformation covers 120 GNU Diffutils message IDs across
`cmp`, `diff`, `diff3` and `sdiff`. Each applet still calls gettext for
individual messages. The source replay removes four traversal cursors and
124 pointer-array slots, including four sentinels. Its source count falls
by 20 explicit raw-pointer type occurrences. The shared transformation
reproduces the previously checked GNU patch compiler inputs byte for byte.
[Diffutils source replay](evidence/diffutils-packed-help-sources.json)

Both packed GNU help implementations also ran in one 499-name executable. Each public dispatch mode matched both canonical compilers for all five utilities, including translated help. The candidate measured 24,957,680 bytes stripped. [Results](evidence/diffutils-patch-packed-help-multicall.json)

The rebuilt archive matched GCC and Clang on 48 file cases each and 24 help and error profiles across four commands. French and German runs checked actual translated option text from the shipped GNU catalogs. All 16 Memcheck runs passed. [Results](evidence/diffutils-packed-help-archive.json)

GNU patch 2.8 is pinned to its canonical signed release.  The exact production
closure is 67 C translation units: all seven program sources and all 60 gnulib
support sources selected by the configured build.  Independent GCC, Clang,
and ASan/UBSan builds each pass the complete upstream suite (49 tests: 47
passes, two documented XFAILs, and no failures), including the `ed`-style
case.  GCC and Clang agree exactly across 28 additional filesystem-aware CLI
comparisons, and Valgrind reports no errors or definite, indirect, or possible
leaks.  The signed-source pin, closure, hashes, dependencies, and test evidence
are recorded in `evidence/patch-2.8-oracle.json`.  Libattr is an oracle-only
dynamic dependency and must be replaced or statically integrated before the
final no-external-library gate.
The same 67-unit production closure has been checked with Cppcheck, GCC
`-fanalyzer`, Clang analyzer/tidy, Flawfinder, and Sparse.  Reviewed path
reports are ownership-transfer, configured-platform, bitmask-enum, or parser-
invariant false positives; the sanitizer and Valgrind gates reproduce no
defect.  Sparse's limitations around generated gnulib alignment storage and a
function attribute are retained explicitly rather than hidden.  Complete
counts, classifications, and raw-log hashes are recorded in
`evidence/patch-2.8-static-analysis.json`.
Deterministic normalization changes ten production sources: `src/patch.c`
exports `rustbox_patch_main` while retaining a conditional standalone `main`;
the generated date parser has its diagnostic source mapping materialized; and
checked-integer widths, narrowing guards, and eager Boolean accumulation are
made explicit where C2Rust otherwise emits invalid Rust.  The exact 67-unit
closure remains unchanged under all three builds; their 147
upstream test executions pass with only the canonical XFAILs, 56 canonical-
versus-normalized differential comparisons are exact, compiler feature
configurations are byte-identical, both object files export both entrypoints,
and Valgrind remains free of real leaks and errors.  Transformation and parity
evidence is in `evidence/patch-2.8-normalization.json`.  C2Rust 0.22.1 now
translates all 67 units with unused functions preserved; the untouched audit
crate and mechanically modernized stable archive compile with no translation
holes and no generated-Rust repairs.  The stable archive exports
`rustbox_patch_main` exactly once; source hashes, modernization operations,
archive symbols, and the deferred raw-pointer/unsafe inventory are recorded in
`evidence/patch-2.8-c2rust.json`.  The linked translated executable passes the
complete 49-case upstream suite, all 28 filesystem-aware canonical
differentials, and Valgrind.  It is 500 KiB stripped versus 164 KiB for the
canonical C executable; linkage, section, and parity evidence is in
`evidence/patch-2.8-hybrid.json`.  GNU patch is integrated into the unified
Rustbox dispatcher with its configured gnulib/internal C surface privately
namespaced.  The resulting 269-name executable is 5,856,208 bytes stripped—a
187,584-byte increase—and retains exact patch parity while passing all prior
combined regressions; integration evidence is in
`evidence/rustbox-multicall.json`.

GNU sed 4.10 is pinned to its canonical signed release.  Its exact configured
production closure is 85 C translation units: 77 gnulib/support sources and
eight sed sources.  Independent GCC and Clang builds each pass the 75-case sed
suite and 287-case gnulib suite with only canonical platform skips;
ASan/UBSan, Valgrind, and 30 cross-compiler CLI/filesystem comparisons are
clean.  Oracle and five-analyzer evidence is recorded in
`evidence/sed-4.10-oracle.json` and `evidence/sed-4.10-analysis.json`.
Deterministic normalization changes 12 sources to export
`rustbox_sed_main`, make checked integer and Boolean semantics explicit, and
materialize one unreachable non-returning control-flow edge.  GCC, Clang,
ASan/UBSan, Valgrind, and 60 canonical-versus-normalized comparisons remain at
exact parity in `evidence/sed-4.10-normalization.json`.  C2Rust translates all
85 units with unused functions preserved, zero translation holes, and zero
generated-Rust repairs; both the raw nightly crate and mechanically modernized
Rust 1.99 archive compile, with hashes and deferred pointer/unsafe inventory in
`evidence/sed-4.10-c2rust.json`.  The translated executable passes both
upstream suites, 30 exact differentials, and Valgrind.  It is 592,248 bytes
stripped versus 208,264 bytes for canonical C; full linkage and parity evidence
is in `evidence/sed-4.10-hybrid.json`.  Sed's configured gnulib/internal C
surface is privately namespaced in the multicall, with its `wctob` asm-label
alias supplied by an explicit ABI bridge.  At that checkpoint the 270-name
binary was 6,111,456 bytes stripped—255,248 bytes above its predecessor—and passed
all combined regressions in `evidence/rustbox-multicall.json`.

GNU Diffutils 3.12 is pinned to its canonical signed release.  Its normal
Linux production closure is 139 C translation units: 124 configured gnulib
sources, 14 program sources, and generated `version.c`; the sanitizer
configuration activates two additional replacement sources.  GCC and Clang
each pass the 33-case Diffutils suite (30 pass, two platform skips, one
expected failure) and the 344-case gnulib suite (301 pass, 43 platform skips),
while ASan/UBSan passes the same Diffutils totals and all 344 gnulib cases
under its documented 297-pass/47-skip instrumentation policy.  Independent
GCC-versus-Clang behavior comparisons pass 48/48 across `cmp`, `diff`,
`diff3`, and `sdiff`.  Valgrind is clean for `cmp`, `diff`, and `sdiff`'s own
process; canonical `diff3`'s two retained 4096-byte buffers are recorded as a
baseline rather than hidden.  Reproducible details are in
`evidence/diffutils-3.12-oracle.json`.  Cppcheck, GCC `-fanalyzer`, Clang
analyzer/Tidy, Flawfinder, and Sparse then review exactly those 139 production
sources.  Their ownership, nullability, configured-header, and parser reports
have zero blocking findings after review; the complete immutable inventory and
reasoning are in `evidence/diffutils-3.12-analysis.json`.  Deterministic
normalization exports `rustbox_cmp_main`, `rustbox_diff_main`,
`rustbox_diff3_main`, and `rustbox_sdiff_main` behind conditional standalone
wrappers.  It also makes checked-arithmetic operand types, Boolean assignments,
and one unreachable post-`_Noreturn` edge explicit for deterministic C2Rust
translation without changing an algorithm.  GCC, Clang, and ASan/UBSan retain
every canonical upstream test total; Valgrind retains the exact canonical
resource baseline; and all 96
canonical-versus-normalized behavior comparisons are byte-exact.  The exact
139-source production closure, generated configuration, dynamic dependency,
and entrypoint-symbol checks are recorded in
`evidence/diffutils-3.12-normalization.json`.  C2Rust translates all 139
production units with unused functions preserved and zero translation holes
or generated-Rust repairs.  Both the raw pinned-nightly
crate and its mechanically modernized Rust 1.99 archive compile; all four
multicall entrypoints are exported exactly once.  Source, declaration-map,
pointer/unsafe, toolchain, modernization, and archive inventories are recorded
in `evidence/diffutils-3.12-c2rust.json`.  The four translated hybrids then
pass both upstream suites, 48 exact differentials, and Valgrind checks.  Diff3
has the exact canonical allocation lifecycle—20 allocations, six frees, and
8,456 bytes in 14 blocks at exit—while optimized Rust drops the last stack
root sooner and therefore changes Valgrind's reachable/lost classification for
160 of those intentionally retained bytes.  Per-command sizes, hashes,
dependencies, and the full parity record are in
`evidence/diffutils-3.12-hybrid.json`.  Its configured C/gnulib surface is
privately namespaced in the multicall.  `program_name` remains a deliberately
shared process global, and a private ABI bridge preserves libc-compatible
full-path `error(3)` diagnostics rather than binding to another translated
package's error policy.  The resulting 274-name binary is 6,340,800 bytes
stripped—229,344 bytes above the sed checkpoint—and passes all 548 dispatcher
comparisons, all 14,022 prior batch cases, both Diffutils upstream suites, 48
exact Diffutils comparisons, and the resource checks recorded in
`evidence/rustbox-multicall.json`.

GNU Grep 3.12 is pinned to its canonical signed release.  Its configured
Linux production closure is 129 C translation units: six Grep engine files,
122 configured gnulib sources, and the generated POSIX colorize selector.
GCC and Clang each pass the 128-case Grep suite (113 pass, 13
platform/expensive skips, two expected glibc failures) and the 315-case
gnulib suite (277 pass, 38 platform skips).  ASan/UBSan passes all 127
functional Grep cases selected for instrumentation and the complete gnulib
suite; the sole excluded case is a ten-million-record throughput test with
fixed wall-clock deadlines.  Independent GCC-versus-Clang behavior checks
pass 36/36 across byte, locale-neutral regex, fixed-string, PCRE, recursive,
binary, NUL-record, context, error, and option paths.  The canonical
process-exit DFA/PCRE allocation baseline is recorded rather than hidden.
Reproducible details are in `evidence/grep-3.12-oracle.json`; production-only
static analysis and normalization are the next gates.
Cppcheck, GCC `-fanalyzer`, Clang analyzer/Tidy, Flawfinder, and Sparse then
review exactly those 129 production translation units.  Ownership-transfer,
allocation-failure, initialized-color, trie-construction, and DFA state
invariants account for the apparent null/leak reports; the upstream,
sanitizer, differential, and resource gates exercise the corresponding paths.
The reviewed immutable inventory has zero blocking findings and is recorded
in `evidence/grep-3.12-analysis.json`.  The one compiler precedence diagnostic
is retained as an explicit parenthesization task for deterministic
normalization.
Deterministic normalization changes ten source files to export
`rustbox_grep_main`, parenthesize the audited conditional, make checked
integer widths explicit, preserve eager Boolean call order, and make two
unreachable post-`die` returns explicit in forms that C2Rust translates
without fallback panics.  GCC, Clang, and ASan/UBSan retain every
canonical suite total; the canonical process-exit allocation baseline is
unchanged; and all 72 canonical-versus-normalized behavior comparisons are
byte-exact.  The exact source closure, rewrites, symbols, dependencies, and
parity record are in `evidence/grep-3.12-normalization.json`.
The exact 129-unit closure then translates with C2Rust 0.22.1 under
`--fail-on-error` and `--preserve-unused-functions`; all 129 declaration maps
are present.  Both the raw nightly crate and the deterministic Rust 1.99
modernization compile, and the release archive exports exactly one
`rustbox_grep_main`.  The 131 generated Rust files contain 101,710 lines and
no `compile_error!`, `todo!`, `unimplemented!`, or fallback `panic!` holes;
the current 10,249 raw-pointer type occurrences are recorded for later
hardening rather than silently treated as safe.  No generated Rust was
hand-repaired.  Reproducible inventories, hashes, compiler diagnostics, and
the 24,216,926-byte pre-link archive are in
`evidence/grep-3.12-c2rust.json`.
The linked translated hybrid preserves PCRE2 support and passes the complete
128-case Grep and 315-case gnulib suites, all 36 canonical-versus-translated
byte-exact comparisons, and an allocation-for-allocation exact Valgrind
comparison with canonical Grep.  Its only C ABI glue is the entrypoint and
the two gnulib libc aliases for `btowc` and `wctob`.  The standalone hybrid is
560,424 bytes stripped versus 163,240 bytes for canonical Grep; multicall
dead-code sharing is measured only after integration.  Reproducible linkage,
size, dependency, suite, differential, and resource evidence is in
`evidence/grep-3.12-hybrid.json`.
Grep's 421 configured C/gnulib definitions are privately namespaced in the
unified multicall.  Dedicated libc-compatible error and character-conversion
bridges prevent binding to another package's gnulib policy; `egrep` and
`fgrep` reproduce the canonical wrapper warnings and inject `-E` and `-F`
without heap allocation.  The resulting 277-name binary is 6,568,416 bytes
stripped—227,616 bytes above the Diffutils checkpoint—and passes all 554
dispatcher comparisons, all 14,022 prior batch cases, every previously
integrated package gate, both Grep upstream suites, 36 exact Grep comparisons,
four direct `egrep`/`fgrep` wrapper comparisons, and the resource checks
recorded in `evidence/rustbox-multicall.json`.

GNU bc 1.08.2, bundling dc 1.5.2, is pinned to its canonical signed release.
The configured Linux production closure is 21 C translation units and 14,826
lines.  Independent GCC and Clang builds each complete all 18 shipped
arbitrary-precision workloads—including the exhaustive transcendental
`checklib.b` pass—and agree byte-for-byte across a further 46 bc/dc language,
CLI, diagnostic, and error cases.  ASan/UBSan covers the 17 bounded shipped
workloads; only `checklib.b` is omitted from instrumentation because its full
high-precision throughput pass already runs under both canonical compilers.
Valgrind reports no definite, indirect, or possible leak and no errors for
either executable; the process-lifetime storage still reachable at exit is
recorded rather than hidden.  The oracle deliberately disables optional
Readline and libedit, so its sole dynamic dependency is libc.  Reproducible
source, build, suite, differential, binary, and resource evidence is in
`evidence/bc-1.08.2-oracle.json`.
Cppcheck, GCC `-fanalyzer`, Clang analyzer/Tidy, Flawfinder, and Sparse then
review exactly those 21 production units.  Allocation-failure paths terminate
through `out_of_memory`/`dc_memfail`; generated Flex and Bison ownership and
dataflow account for the apparent null, leak, and uninitialized reports; and
the dc byte-output traversal checks its node before each access.  The reviewed
inventory has zero blocking findings and no canonical source changes.  Exact
tool counts, artifact hashes, process-exit resource baselines, and finding
dispositions are in `evidence/bc-1.08.2-analysis.json`; deterministic
normalization exports `rustbox_bc_main` and `rustbox_dc_main` from `bc/main.c`
and `dc/dc.c` while retaining conditional standalone wrappers.  It also
removes the generated scanner's 55 diagnostic-only `#line` controls—there are
no `__LINE__` or `__FILE__` consumers—so C2Rust declaration-map ranges track
monotonic physical `scan.c` offsets.  GCC and Clang reproduce all 18 canonical workload outputs exactly,
ASan/UBSan repeats the bounded 17-workload set, 92 canonical-versus-normalized
comparisons are byte-exact, and both Valgrind allocation summaries match the
canonical baselines.  The exact tree hashes, entrypoint symbols, source
closure, binaries, and parity record are in
`evidence/bc-1.08.2-normalization.json`.
The exact normalized 21-unit closure now translates completely with C2Rust
0.22.1 under `--fail-on-error` and `--preserve-unused-functions`.  Both the
historical nightly output and its deterministic Rust 1.99 modernization
compile without `compile_error!`, `todo!`, `unimplemented!`, or fallback
`panic!` holes, and the release archive exports exactly one each of
`rustbox_bc_main` and `rustbox_dc_main`.  C2Rust's optional declaration-map
export is disabled because its metadata-only foreign-item pass panics after
successfully translating all 21 units; no partial maps are accepted and no
generated Rust is hand-repaired.  The 23 generated Rust files contain 24,740
lines and 3,468 raw-pointer type occurrences, recorded for the later safety
phase.  The 23,726,090-byte pre-link archive, exact source and output hashes,
toolchain checks, linkage deduplication, and complete unsafe inventory are in
`evidence/bc-1.08.2-c2rust.json`.  The linked translated bc and dc pass all 18 shipped
arbitrary-precision workloads, including the exhaustive `checklib.b`, all 46
bc/dc language, CLI, diagnostic, and error comparisons, and exact canonical
Valgrind allocation-lifecycle comparisons with zero errors.  The only C ABI
glue is the entrypoint.  The standalone stripped binaries are 423,592 bytes
for bc and 378,168 bytes for dc, versus canonical C's 93,016 and 55,528 bytes;
multicall dead-code sharing is measured only after integration.  Reproducible
linkage, dependency, size, differential, workload, and resource evidence is
in `evidence/bc-1.08.2-hybrid.json`.  All 248 non-entrypoint C symbols are
private in the unified link.  The resulting two applets add 123,856 stripped
bytes to Rustbox and retain the full hybrid parity gates; integration evidence
is in `evidence/rustbox-multicall.json`.

attr 2.6.0 is pinned to its canonical signed Savannah release.  The configured
static, no-NLS production closure is 21 C units and 3,702 lines across
`attr`, `getfattr`, `setfattr`, libattr, and their filesystem-walk support.
Independent GCC and Clang builds pass both ordinary upstream components and
agree byte-for-byte and state-for-state across 22 CLI, encoding, recursive,
mutation, and error cases; ASan/UBSan repeats the upstream suite.  The one
upstream root-only `trusted.*` symlink component is intentionally skipped
because container root lacks the required kernel capability.  The ordinary
`user.*` coverage runs on a Linux xattr-capable Docker volume, and Valgrind
reports zero errors or lost bytes for mutation and query paths.  Exact source,
compiler, test, binary, dependency, differential, and resource evidence is in
`evidence/attr-2.6.0-oracle.json`.  Cppcheck, GCC `-fanalyzer`, Clang
analyzer/Tidy, Flawfinder, and Sparse then review exactly those 21 production
units.  The reviewed inventory has zero blocking findings and no canonical
source changes; the allocation-exit paths, zero-element qsort call, analyzer
parser limitation, conversion candidates, and public libattr surface are
recorded explicitly in `evidence/attr-2.6.0-analysis.json`.  Deterministic
normalization changes the three public-tool sources plus the compatibility
syscall wrapper: it exports conditional multicall entrypoints, gives the
unsigned attribute length its matching format, guards the configured-libc
zero-element qsort call, retains realloc ownership until allocation succeeds,
and omits ELF symbol-version aliases only in the multicall translation
configuration because C2Rust cannot represent them.  GCC, Clang, and
ASan/UBSan retain the 2-pass/1-capability-skip upstream result; 44 independent
canonical-versus-normalized differential comparisons are exact, and the
Valgrind heap lifecycles remain identical to the canonical builds.  The exact
rewrites, entrypoint symbols, compiler closures, and parity evidence are in
`evidence/attr-2.6.0-normalization.json`.  C2Rust then translates that exact
21-unit closure with unused functions preserved.  The untouched audit output
and mechanically modernized Rust 1.99 crate both compile with no translation
holes and no generated-Rust source repairs; the historical-nightly check
injects only the `c_variadic` crate feature that C2Rust omitted for its emitted
`VaList` declarations.  The 23 Rust files contain 10,952 lines and 2,259
raw-pointer type occurrences for the later safety phase.  All three multicall
entrypoints are unique in the 23,461,086-byte intermediate archive.  Complete
hashes, compile diagnostics, modernization records, and unsafe inventory are
in `evidence/attr-2.6.0-c2rust.json`.  The linked translated tools retain the
2-pass/1-capability-skip upstream result, pass all 22 exact differential
cases, and match canonical output and Valgrind allocation lifecycles exactly.
Their separate stripped executables total 693,152 bytes before multicall
runtime sharing.  Full linkage, behavior, resource, and size evidence is in
`evidence/attr-2.6.0-hybrid.json`.  All 46 non-entrypoint C symbols are private
in the unified link; integration adds only 25,344 stripped bytes and retains
the complete upstream, differential, and resource gates in
`evidence/rustbox-multicall.json`.

acl 2.4.0 is pinned to its canonical signed Savannah release.  The archive,
detached signature, release-key fingerprint, and all 274 archive members are
verified before its `chacl`, `getfacl`, and `setfacl` production closure is
built or translated.  That closure is 72 unique C units: 51 libacl, 14
filesystem/support, and seven tool sources.  Independent GCC and Clang builds
each pass all 13 runnable upstream tests with the two canonical NFS expected
failures; one root permission/device test has a separately pinned Docker
platform failure.  Their standalone oracles embed the release's own libacl
and depend only on libc, agree across 30 CLI and filesystem-state comparisons,
and pass exact Valgrind leak/error gates.  ASan is clean, while UBSan exposes
four instances of the same canonical null-pointer-offset defect at
`__libobj.c:82`; its exact failing test log is retained as a required
normalization target rather than suppressed.  Source, compiler, test,
differential, dependency, sanitizer, and resource evidence is in
`evidence/acl-2.4.0-oracle.json`.  Cppcheck, GCC `-fanalyzer`, Clang
analyzer/Tidy, Flawfinder, and Sparse then audit exactly the same 72-unit
production closure.  Their reviewed baseline has one demonstrated blocker:
the UBSan pointer-before-null-check ordering.  The matching `acl_free`
ordering and realloc ownership repair are mandatory mechanical normalization;
infeasible internal-API paths and hardening inventories remain recorded rather
than silently discarded in `evidence/acl-2.4.0-analysis.json`.  Deterministic
normalization changes seven files: the two object-pointer conversions now
occur after their null checks, `setfacl` retains realloc ownership on failure,
the three tools export conditional multicall entrypoints, and getfacl/setfacl
diagnostic state is placed in explicit per-applet namespaces.  GCC, Clang, and
ASan/UBSan retain the complete runnable upstream result with no undefined-
behavior diagnostic; 60 canonical-versus-normalized comparisons are exact and
Valgrind allocation summaries match the canonical tools.  LeakSanitizer alone
is disabled in the root test because that fixture runs under ptrace; Valgrind
remains the leak gate.  Exact rewrites, source closure, symbols, and parity are
recorded in `evidence/acl-2.4.0-normalization.json`.  C2Rust then translates
all 72 production units with unused functions preserved.  Its initial CFG
panic is eliminated by the verified standard-statement macro rewrite; the
untouched audit output and mechanically modernized Rust 1.99 crate compile
with no translation holes and no generated-Rust source repairs.  The 74 Rust
files contain 38,636 lines and 7,482 raw-pointer type occurrences for the
later safety phase.  All three entrypoints are unique in the 23 MB intermediate
archive.  Complete input hashes, diagnostics, modernization records, and
unsafe inventory are in `evidence/acl-2.4.0-c2rust.json`.  The three linked
translated tools pass all 13 runnable upstream tests, both canonical NFS
expected failures, and all 30 state-aware differential cases.  Valgrind finds
zero errors and frees every allocation; generated temporary aggregate storage
adds two short-lived allocations to setfacl and four to getfacl, recorded
explicitly rather than misreported as an exact allocation lifecycle.  Their
separate stripped executables total 1,069,184 bytes before multicall sharing.
Full behavior, resource, dependency, and size evidence is in
`evidence/acl-2.4.0-hybrid.json`.  All 82 non-entrypoint C symbols are private
in the unified link; integration adds 66,656 stripped bytes and retains the
complete help/version, upstream, differential, platform-baseline, and Valgrind
gates in `evidence/rustbox-multicall.json`.

LZ4 1.11.1 is pinned to its canonical GitHub release asset and the separate
upstream SHA-256 asset.  Upstream publishes no cryptographic release signature
and uses a lightweight tag, so that authentication limitation is explicit
rather than described as a signed release.  Its four installed command names
share one executable built from an exact 12-source, 16,809-line closure with
the release's own liblz4 and xxhash embedded.  Independent GCC and Clang builds
and GCC ASan/UBSan each pass the broad upstream essentials suite; GCC and Clang
also agree across 27 byte-and-filesystem differential cases covering aliases,
frame and legacy compression, decompression, streams, list mode, options, and
errors.  Compression and decompression Valgrind gates report zero errors and
free every allocation, and both oracles depend only on libc.  Source,
compiler, dependency, differential, sanitizer, and resource evidence is in
`evidence/lz4-1.11.1-oracle.json`.  Cppcheck, GCC's path-sensitive analyzer,
Clang Analyzer/Tidy, Flawfinder, and Sparse then audit that exact closure.  The
one demonstrated canonical defect is a signed `int` passed to an unsigned
printf conversion in help output.  The normalization gate also requires
explicit zero-length dictionary-copy guards and replaces an exactly-sized
`strcpy`/`strcat` output-name construction with a bounded copy.  GCC's reported
realloc double free and constructor-local resource leaks are path-model
artifacts; both supported compilers, sanitizers, and Valgrind independently
close those paths.  Exact finding counts and review decisions are pinned in
`evidence/lz4-1.11.1-analysis.json`.
The deterministic normalization changes only `programs/lz4cli.c`,
`programs/lz4io.c`, and `lib/lz4frame.c`, exposes `rustbox_lz4_main`, and
selects upstream's portable `memcpy` memory-access implementation.  Its
human-size formatter uses `double` for the integer-derived two-decimal display,
avoiding C2Rust's non-C-compatible `f128` variadic representation.  GCC,
Clang, and GCC ASan/UBSan each
pass the complete essentials suite after normalization.  Both optimized builds
match their corresponding canonical compiler across all 27 cases (54 exact
comparisons), while Valgrind retains the canonical allocation/free counts for
both compression and decompression.  Exact transformations, source closure,
entrypoints, dependencies, sizes, and parity are recorded in
`evidence/lz4-1.11.1-normalization.json`.
C2Rust translates all 12 multithreaded production units with unused functions
preserved and no holes.  The untouched generated crate compiles on its pinned
historical nightly; the mechanical stable-Rust pass maps its one GCC atomic
exchange to `AtomicI32::swap(Acquire)` and otherwise uses the same shared
opaque-type, variadic, and raw-static transformations as earlier applets.  The
14 stable Rust files contain 36,141 lines and 7,103 raw-pointer type
occurrences for the later safety phase.  No generated semantic repair is
needed, `f128` is absent, and `rustbox_lz4_main` is unique in the release
archive.  Complete inputs, diagnostics, modernization, dependency, and unsafe
inventory are in `evidence/lz4-1.11.1-c2rust.json`.
The linked translated executable passes all 27 byte-and-filesystem cases and
the complete upstream essentials suite, including multithreading, mmap source
mutation, custom block sizes, legacy frames, and list formatting.  Valgrind
finds zero errors and frees every allocation; compression exactly retains the
canonical heap lifecycle, while decompression adds one fully freed 64-byte
Rust startup allocation.  Its stripped standalone size is 586,784 bytes before
multicall sharing.  Full behavior, resource, dependency, and size evidence is
in `evidence/lz4-1.11.1-hybrid.json`.
All four names are integrated into Rustbox.  The unified link keeps all 206
non-entrypoint LZ4, liblz4, and XXH C symbols private, passes 580/580 aggregate
help/version comparisons and all 14,022 prior batch cases, and repeats the full
LZ4 behavior suite. Compression retains the standalone allocation lifecycle.
On the current 499-name ELF, decompression and the canonical utility both
make and free 29 allocations. Valgrind traces the full 192-byte difference to
glibc thread-local storage for the two worker threads, 368 bytes per thread
in Rustbox and 272 in the standalone canonical program.
Integration adds 270,336 stripped bytes, substantially less than the 586,784-byte
standalone translated executable.  Unified evidence is in
`evidence/rustbox-multicall.json`.

GNU Gzip 1.14 is pinned to its signed canonical Savannah release.  Its full
installed surface is 14 names: one native `gzip` executable, the hard-linked
`uncompress` alias, and twelve upstream shell interfaces.  Independent GCC,
Clang, and GCC ASan/UBSan builds each pass all 29 runnable upstream tests with
the same one root/platform skip.  GCC and Clang agree across 54 exact command,
byte-stream, and filesystem comparisons; both optimized builds emit identical
compressed bytes.  Compression and decompression Valgrind gates report zero
errors and free every allocation, and the oracle executable depends only on
libc.  The two compilers select the same exact 69-translation-unit production
closure.  Authentication, source, compiler, dependency, differential,
sanitizer, and resource evidence is in `evidence/gzip-1.14-oracle.json`.
Cppcheck, GCC `-fanalyzer`, Clang Analyzer/Tidy, Flawfinder, and Sparse audit
that same closure in `evidence/gzip-1.14-analysis.json`.  The demonstrated
normalization blocker is gnulib `vasnprintf` forming or passing a null pointer
for zero-length operations, matching the canonical UBSan nonnull-attribute
diagnostic.  Other required translation preparations make fatal range control
flow explicit, split legacy condition side effects, bound name-buffer copies,
and select the canonical portable CRC implementation if C2Rust cannot express
the x86 PCLMUL intrinsics.  Sparse's intrinsic parser failures and the reviewed
path-model false positives remain recorded rather than silently discarded.
Deterministic normalization changes only `gzip.c`, `deflate.c`,
`lib/malloca.c`, and `lib/vasnprintf.c`: it exports `rustbox_gzip_main`, makes
the fatal pack-level range boundary explicit, guards the demonstrated
zero-length null copy, and materializes the checked allocation-size width.
The build selects upstream's portable slice-by-8 CRC implementation through
its configure cache instead of translating the optional x86 PCLMUL intrinsics.
GCC and Clang each retain all 29 runnable upstream passes and compare exactly
to their corresponding canonical oracle across all 54 cases.  The normalized
ASan/UBSan build also passes the full runnable suite with the nonnull-attribute
checker enabled, confirming that the source repair replaces the earlier
suppression.  Compression and decompression retain the exact canonical
Valgrind allocation lifecycles.  The resulting 68-unit translation closure,
all 108 canonical comparisons, exact transformations, compiler results, and
resource evidence are in `evidence/gzip-1.14-normalization.json`.
C2Rust translates the complete 68-source portable production closure with no
generated holes.  Its untouched full audit isolates one unrepresentable ABI:
x86-64 C `long double` in variadic arguments becomes the `f128` crate, which
cannot implement Rust's sealed `VaArgSafe` trait.  The compile-clean reachable
partition therefore translates 64 sources and retains only `vasnprintf`,
`printf-args`, and `printf-parse` as canonical C objects; the optional
`printf-frexpl` helper is neither translated nor linked.  Both the untouched
reachable crate on C2Rust's historical nightly and the mechanically modernized
crate on stable Rust 1.99 compile without holes or generated semantic repairs.
The 66 stable Rust files contain 25,282 lines and 4,086 raw-pointer type
occurrences for the later safety phase.  Complete translation, diagnostics,
partition, modernization, dependency, and unsafe inventory is in
`evidence/gzip-1.14-c2rust.json`.
The linked hybrid extracts exactly those three C archive members and retains
the twelve canonical shell interfaces around the translated `gzip` engine.
It passes the complete 29-runnable-case upstream suite with the canonical one
skip, all 54 command/stream/filesystem comparisons across all 14 installed
names, byte-identical compression, and exact canonical Valgrind allocation
lifecycles.  The standalone translated executable strips to about 0.4 MB;
the much larger static archive is link inventory rather than release size.
Full behavior, bridge, resource, dependency, symbol, and size evidence is in
`evidence/gzip-1.14-hybrid.json`.
The translated native `gzip` engine is also integrated into the unified
Rustbox dispatcher.  Native equivalents of upstream's `gunzip`, `zcat`,
`zcmp`, `zdiff`, `zforce`, `zgrep`, `zegrep`, `zfgrep`, `zmore`, `znew`, and
`gzexe` shell frontends, plus an internal Gzip-to-Less `zless`, provide all
fourteen public names without invoking a shell inside Rustbox.  The comparison,
search, and pager frontends reuse the integrated GNU Diffutils and Grep engines,
Util-linux `more`, and Less through internal Gzip pipes.  Their expanded
108-case differential passes,
compression is byte-identical, decompression matches canonical bytes, and
Valgrind matches the canonical engine lifecycles.  All Gzip and gnulib
symbols except the three deliberate entrypoints are private to the applet,
including its independent Rust personality symbol.  Unified
evidence is in `evidence/rustbox-multicall.json`.  The first three native
frontend names add no stripped bytes beyond the Gzip engine; `zcmp` and `zdiff`
add 8,192 stripped bytes, and the three `zgrep` personalities add 4,096 bytes;
`zmore` adds no further stripped bytes, `znew` adds 8,208 bytes, and `gzexe`
adds 8,192 bytes.

Less 710 is pinned to Mark Nudelman's signed canonical release.  Its complete
38-source production closure passes the 19-case upstream terminal suite under
GCC, Clang, and ASan/UBSan, and the two independent builds agree across 22
public `less` and `lessecho` comparisons.  The six-tool static audit and
deterministic entrypoint normalization retain those results.  C2Rust emits all
38 sources and all 38 declaration maps without holes.  Eight mechanically
reviewed casts restore the destination-type promotions used by C23 `ckd_mul`
and `ckd_add`; no algorithm is changed.  The stable crate contains 77,087 Rust
lines and 10,041 raw-pointer type occurrences for the later safety phase.  The
linked translated fixture passes all 22 comparisons and exactly matches both
canonical allocation lifecycles under Valgrind.  It strips to 924,648 bytes
versus 304,552 bytes for the canonical standalone binary; terminal-info code
is still a fixture-time shared dependency and must be internalized at the
final static release gate.  Translation and hybrid evidence is in
`evidence/less-710-c2rust.json` and `evidence/less-710-hybrid.json`.
Both names are privately namespaced and integrated into Rustbox; their 22-case
multicall differential and resource checks pass, and Less also supplies the
final internal `zless` frontend.

XZ Utils 5.8.4 is pinned to Lasse Collin's signed canonical release, including
the September 2026 security fix.  Its exact 101-source production closure
(34,216 lines) builds independently with GCC and Clang with Landlock enabled;
the sanitizer build follows upstream's requirement to disable only the
sandbox instrumentation conflict.  All three builds pass the 22-case upstream
suite.  The compiler oracles agree on 70 behavioral cases across every one of
the 23 installed command and compatibility names, and emit byte-identical
`.xz` and `.lzma` streams.  Each physical command depends only on libc because
liblzma is built internally.  Valgrind reports no definite, indirect, or
possible loss and no memory errors; canonical XZ intentionally retains its
codec state until process exit.  Reproducible oracle details are in
`evidence/xz-5.8.4-oracle.json`.  The five-tool production audit found no
demonstrated canonical defect.  Deterministic normalization changes only three
entrypoint source files to export four physical command personalities, and
selects upstream's portable C CRC implementation for translation.  All three
normalized compiler suites pass, and both canonical compiler baselines agree
with normalization across 140/140 comparisons.  Audit and normalization
evidence is in `evidence/xz-5.8.4-static-analysis.json` and
`evidence/xz-5.8.4-normalization.json`.  C2Rust translates all 101 production
sources and both decoder personalities as 102 actions without holes.  The
translation-source build retains all 22 upstream tests and all 70 public
comparisons after selecting XZ's documented pure-C range decoder and omitting
two optional compiler-specific optimizations.  One repeated aligned-copy type
pattern accounts for 474 of 487 raw compiler diagnostics; deterministic,
audited repairs also restore four integer truth tests, five `size_t` arithmetic
orders, one shadowed binding, and two local static tables.  The complete
104-file crate checks and release-builds on stable Rust 1.99.  Translation,
repair, unsafe inventory, and build evidence is in
`evidence/xz-5.8.4-c2rust.json`.  The translated archive and fourteen native
shell replacements are now privately integrated into Rustbox.  All 70 XZ
public comparisons and all 690 aggregate help/version comparisons pass;
compression is byte-identical and both engine directions have zero Valgrind
errors and no lost bytes.  Unified linkage and resource evidence is in
`evidence/rustbox-multicall.json`.

zstd 1.5.7 is pinned to Meta's canonical checksum-authenticated release and
annotated release commit.  Its exact 45-source production closure (56,648
lines) builds independently under GCC, Clang, and ASan/UBSan with all native
compression, decompression, dictionary, benchmark, legacy-decoder, and POSIX
thread functionality enabled.  All three builds pass the complete upstream
`make check` suite.  The two optimized oracles agree on all 17 public command
comparisons across `zstd`, `zstdmt`, `unzstd`, `zstdcat`, `zstdgrep`, and
`zstdless`, and produce byte-identical frames.  The physical command depends
only on libc: optional zlib, liblzma, and liblz4 foreign-format backends are
deliberately disabled because Rustbox already owns those formats and must not
gain external runtime dependencies.  Both Valgrind directions report zero
errors and no definite, indirect, or possible loss.  Reproducible details are
in `evidence/zstd-1.5.7-oracle.json`.  The five-tool production audit
found no demonstrated canonical defect.  Deterministic normalization changes
only `programs/zstdcli.c` to export `rustbox_zstd_main`, and zstd's documented
`ZSTD_NO_ASM=1` configuration selects its portable C Huffman implementation in
place of one optional x86-64 assembly unit.  The exact 44-source portable
closure passes all three complete upstream suites and 34/34 canonical versus
normalized command comparisons, with no external runtime library beyond
libc.  Audit and normalization evidence is in
`evidence/zstd-1.5.7-static-analysis.json` and
`evidence/zstd-1.5.7-normalization.json`.  C2Rust then translates every one of
the 44 portable production sources with `--fail-on-error` and
`--preserve-unused-functions`: the 46-file, 217,221-line stable Rust 1.99
crate contains no translation holes or generated semantic repairs.  Its
25,255 raw-pointer type occurrences and 7,643 unsafe functions are recorded
for the later safety phase.  Fourteen retained upstream assembly directives
are reviewed loop alignment, padding, and one compiler-ordering barrier—not
algorithm holes.  The linked hybrid passes all 17 public comparisons, emits
byte-identical frames, and has zero Valgrind errors or lost bytes in both
directions.  Translation and hybrid evidence is in
`evidence/zstd-1.5.7-c2rust.json` and `evidence/zstd-1.5.7-hybrid.json`.
All six names are now integrated with privately namespaced engine symbols and
native frontends.  The unified executable passes all 690 help/version checks,
all 14,022 pre-existing batch regressions, the 17-case zstd differential, and
both zstd Valgrind directions; combined evidence is in
`evidence/rustbox-multicall.json`.

GNU tar 1.35 is pinned to Sergey Poznyakoff's canonical signed release.  Its
exact 197-source production closure comprises 24 tar units, GNU `rmt`, six tar
support units, and 166 configured gnulib units (67,232 lines); no configured
support source is omitted.  GCC, Clang, and ASan/UBSan builds each run all 224
upstream tests: 202 pass, 20 are upstream-declared skips, and the only two
failures require Docker capabilities for trusted xattrs and binary capability
restoration.  Both huge sparse-file cases, including storage above 8 GiB and
listing above 2^33 bytes, pass in all three builds.  GCC and Clang agree on all
18 command, protocol, archive, extraction-tree, and compression-personality
comparisons.  Valgrind reports no lost allocation for create, list, or `rmt`;
extract records the exact canonical process-exit cleanup baseline of 152 direct
and one indirect byte, which the multicall integration must improve rather
than inherit.  The canonical oracle uses libacl and external compressors only
as test fixtures; the final executable must reuse Rustbox's integrated ACL and
compression engines and add no external runtime dependency.  Reproducible
evidence is in `evidence/tar-1.35-oracle.json`.  The complete 197-unit
Cppcheck, GCC `-fanalyzer`, Clang analyzer/tidy, Flawfinder, and configured
Sparse audit found no demonstrated canonical defect; Sparse finishes with no
parser error after one analyzer-only same-alignment spelling for gnulib scratch
storage.  Its locked findings and ownership review are in
`evidence/tar-1.35-static-analysis.json`.  Deterministic normalization changes
only `src/tar.c`, `rmt/rmt.c`, and gnulib `human.c`: the first two export the
multicall entrypoints while retaining standalone wrappers, and the third uses
an equivalent `unsigned long` local only where
`UINTMAX_MAX == ULONG_MAX`.  That target-guarded spelling removes C2Rust's one
unsupported long-double conversion without changing an algorithm or data
layout.  GCC, Clang, and ASan/UBSan each reproduce the complete 224-test result,
both canonical-versus-normalized differentials pass 18/18, and a strict
per-unit C2Rust probe translates all 197 production actions with zero failures.
Reproducible details are in `evidence/tar-1.35-normalization.json`; combined
strict translation covers all 197 production actions.  The 199-file stable
Rust 1.99 crate builds with no placeholder or compile-error holes after one
reusable C23 checked-arithmetic modernization handles 80 mixed-type
`ckd_add`, `ckd_sub`, and `ckd_mul` sites.  Five C2Rust fallthrough guards are
all unreachable immediately after canonical `_Noreturn` calls.  GNU's four
x86-64 SysV long-double/variadic units remain canonical C because Rust's
stable `VaList` and the translator's `f128` wrapper cannot represent that ABI
faithfully; their translated forms remain in the audit inventory.  The
25,082 raw-pointer type occurrences and 5,775 unsafe functions are recorded
for the later safety phase.  Reproducible translation evidence is in
`evidence/tar-1.35-c2rust.json`.
The first linked hybrid passes all 18 canonical comparisons for `tar` and
`rmt`, including byte-identical deterministic archives, extraction trees, the
remote-tape protocol, and gzip/xz/zstd personalities.  Create, list, and
`rmt` have zero Valgrind errors or lost bytes.  A deterministic ownership
repair also frees the three name-list allocations that canonical tar leaves
for process exit, reducing extract from 152 direct plus one indirect lost byte
to zero without changing any of the 18 behavior comparisons.  The temporary
standalone bridge links system libacl only as an independent oracle fixture.
In the unified executable, tar's 13 ACL API imports and Coreutils' ten ACL
imports are deterministically rebound to Rustbox's privately namespaced
translated ACL archive; the final ELF has no `libacl.so` dependency.  Tar's
GNU underscore helpers and four canonical long-double/variadic residue objects
are namespaced with the translated archive.  A deterministic rmt repair routes
program metadata through gnulib argp's single shared globals, removing archive
member-order sensitivity without changing standalone tar help.  The integrated
binary passes all 18 tar/rmt comparisons, all four zero-loss Valgrind paths,
all 690 aggregate dispatcher comparisons, and all 14,022 pre-existing batch
regressions.  Hybrid and unified evidence is in
`evidence/tar-1.35-hybrid.json` and `evidence/rustbox-multicall.json`.

Ncurses 6.6 is pinned to Thomas E. Dickey's canonical signed stable release.
The archive, detached signature, current release-key fingerprint, and all
1,298 archive members are authenticated before use.  The scoped wide-character
oracle builds the ten installed native personalities (`captoinfo`, `clear`,
`infocmp`, `infotocap`, `tabs`, `tic`, `toe`, `tput`, `tset`, and `reset`),
the generated `ncursesw6-config` helper, and shared/static `ncursesw`, `panelw`,
`formw`, `menuw`, `tinfow`, and `ticw` libraries.  Ada, the C++ binding,
interactive demo binaries, GPM, and PCRE2 are outside this utility tranche.
GCC, Clang, and ASan/UBSan cover the same 264-source production closure; all
33 scoped header checks pass per compiler, all 27 functional compiler
differentials pass, and all ten native personalities report zero Valgrind
errors with no direct or indirect loss on their version paths.

The sanitizer oracle also records one canonical upstream defect during
terminfo installation: `read_entry.c:92` left-shifts byte value 255 into a
signed `int`.  Only that exact diagnostic is allowlisted for the canonical
install; normalization must remove the signed-shift UB while retaining
byte-identical terminfo output and behavior.  Reproducible evidence is in
`evidence/ncurses-6.6-oracle.json`.  The production-only
Cppcheck, GCC `-fanalyzer`, Clang analyzer/tidy, Flawfinder, and Sparse audit
is now complete and reproducibly locked in
`evidence/ncurses-6.6-static-analysis.json`.  It confirms the sanitizer's one
signed-shift defect and finds no second demonstrated canonical defect; Sparse
has no parser error.  The remaining reports are explicit translation and
ownership inventory, including analyzer paths disproved by control-flow
macros, initialization macros, configured invariants, and the zero-loss
public Valgrind paths.
Deterministic normalization changes exactly nine files: seven installed-tool
sources export multicall entrypoints while retaining standalone wrappers, all
three compiled-number byte-assembly sites promote the input byte to `unsigned`
before shifting, and four function-local static blank values receive unique
internal names so C2Rust can hoist them without colliding with ordinary C
locals.  Six program sources also retain their standalone `_nc_progname`
definition outside multicall builds but share one exported cell inside the
combined crate, preserving alias-specific diagnostics without duplicate C ABI
symbols.  These changes remove the canonical signed-shift UB and Rust naming
restrictions without changing values, storage duration, or control flow.  GCC
and Clang each pass all 27
canonical comparisons, both complete installed terminfo trees are
byte-identical, ASan/UBSan installation is clean, and all ten normalized native
personalities pass Valgrind.  Reproducible evidence is in
`evidence/ncurses-6.6-normalization.json`.  Strict independent C2Rust 0.22.1
probing translates all 264/264 normalized production sources with
`--fail-on-error` and `--preserve-unused-functions`.  The complete combined
266-file Rust crate has no translation-hole macros and compiles with zero
errors on stable Rust 1.99.0 after the shared deterministic modernization
pass.  It required no Ncurses-specific generated-Rust repair.  Complete
translation, pointer/unsafe, modernization, and compiler evidence is in
`evidence/ncurses-6.6-c2rust.json`.  The optimized archive exports each of the
seven entrypoints exactly once and links all ten native personalities without
canonical C residue or an external Ncurses library.  All 27 hybrid differential
cases and all ten Valgrind version paths pass.  `toe -a` compares exact record
multisets because upstream deliberately emits filesystem `readdir` order;
running both binaries against the same terminfo tree is byte-identical.
Reproducible hybrid evidence is in `evidence/ncurses-6.6-hybrid.json`;
all eleven public names are now integrated into the unified Rustbox dispatcher;
`ncursesw6-config` is an in-process native frontend rather than a copied shell
script.
The shared executable retains the seven translated entrypoints exactly once,
isolates 1,063 Ncurses implementation symbols, and has no canonical C residue
or external Ncurses dependency for those translated applets.  All 27 canonical
multicall comparisons, eleven multicall Valgrind paths, and the complete 884-case
cross-package dispatcher audit pass.  Reproducible unified evidence is in
`evidence/rustbox-multicall.json`.

GNU Findutils 4.10.0 is pinned to the latest canonical stable release from the
GNU archive.  The archive, detached signature, Bernhard Voelker release-key
fingerprint, and all 2,214 extracted source paths are authenticated before use.
The public scope is `find`, `xargs`, `locate`, and the generated `updatedb`
frontend; `frcode` is retained as a private database encoder.  SELinux is
explicitly disabled.  GCC, Clang, and ASan/UBSan independently compile the
same 218-source production closure.  GCC and Clang each pass 615 DejaGNU
checks plus the complete gnulib and shell suites with only the 41 identical
platform/expense skips, and all 38 stateful compiler differentials pass,
including filesystem traversal, `-exec`, null-delimited `xargs`, LOCATE02
encoding, and a functional `updatedb` rebuild.  The four compiled programs
have zero Valgrind errors and no direct, indirect, or possible loss on their
version/empty-input paths.

The sanitizer oracle demonstrates one canonical upstream defect:
`locate/locate.c:200` left-shifts signed `-1` while decoding a negative
LOCATE02 prefix delta.  Its minimal reproducer and exact diagnostic are locked
in the evidence; deterministic normalization must replace that expression
with defined signed-16-bit arithmetic while preserving database bytes and all
behavior.  Reproducible evidence is in
`evidence/findutils-4.10.0-oracle.json`.

Deterministic normalization changes exactly five sources.  The decoder now
constructs the unsigned 16-bit value from two bytes with defined arithmetic
and explicitly maps values above `0x7fff` into the signed range; it no longer
left-shifts a negative operand or relies on implementation-defined narrowing.
The same mechanical pass exports narrow C ABI entrypoints for `find`, `xargs`,
`locate`, and private `frcode` while retaining their conditional standalone
wrappers.
On LP64 targets, the existing `long double` to `uintmax_t` conversion in
`gl/lib/human.c` is spelled as an `unsigned long` conversion under the proven
`UINTMAX_MAX == ULONG_MAX` condition so C2Rust can represent the same range
and C conversion semantics; other targets retain the canonical cast.
GCC, Clang, and ASan/UBSan each retain the complete 218-source production
closure and pass all upstream suites.  All 76 canonical-versus-normalized
stateful comparisons pass, the sanitizer reports no undefined behavior or
address errors, and all four normalized programs pass Valgrind.  Reproducible
evidence is in `evidence/findutils-4.10.0-normalization.json`.

Strict C2Rust 0.22.1 translates all 193 installed-runtime sources with
`--fail-on-error` and `--preserve-unused-functions`; 24 gnulib test-only
sources and the standalone `getlimits` build helper are excluded from the
runtime closure.  Bison-generated `parse-datetime.c` is translated in a
singleton batch because its `#line` spans break only C2Rust's optional
declaration-map emitter; the translated code itself is complete.  The
no-hole stable crate contains 190 translated sources and exports all four
entrypoints exactly once.  The complete audit retains the three remaining
sources and records Rust's sealed `VaArgSafe` rejection of C2Rust's `f128`
wrapper; the hybrid therefore keeps only canonical `printf-args.c`,
`printf-parse.c`, and `vasnprintf.c` for the x86_64 SysV `long double`
variadic ABI.  All 38 hybrid stateful comparisons and all four Valgrind paths
pass.  Reproducible evidence is in `evidence/findutils-4.10.0-c2rust.json`
and `evidence/findutils-4.10.0-hybrid.json`.
All four public names are integrated into the unified dispatcher.  `updatedb`
is no longer an installed shell dependency: an in-binary C coordinator streams
the translated `find` through the already linked translated GNU `sort` and the
translated private `frcode` encoder.  All 38 stateful canonical-versus-multicall
cases, including byte-identical database generation, and all four multicall
Valgrind paths pass.  Reproducible evidence is in
`evidence/findutils-4.10.0-multicall.json` and
`evidence/rustbox-multicall.json`.

GNU Bison 3.8.2 is complete for its declared C/C++ scope.  The signed oracle's
exact 152-source production closure has a strict, no-hole C2Rust translation;
four canonical C files remain only for the x86_64 SysV `long double` variadic
ABI.  The unified multicall privately namespaces 1,063 Bison symbols and
exports native `bison` and `yacc` frontends.  Its 22 required skeleton, M4,
CSS, and XSLT resources (679,009 bytes) are embedded, and Bison invokes the
already integrated GNU M4 applet through `/proc/self/exe`; no installed Bison
datadir or external M4 executable is required.  `--print-datadir` materializes
a verified content-addressed resource directory that remains usable after the
command exits.  HTML report transformation still follows upstream by using
the optional external `xsltproc`; it is not part of the C/C++ completion gate.

The final artifact passes all 12 independent canonical comparisons, compiles
and runs five generated C/C++ parsers, matches native yacc behavior, leaks no
temporary extraction directories, and is clean under Valgrind.  A complete
776-group upstream inventory found 707 passing in-scope groups and 13
environmental skips; the other 56 groups are exactly the declared Java/D
exclusions.  The one diagnostic-name mismatch found by that sweep was fixed
and its upstream group passes on the final binary.  The combined executable is
27,504,976 bytes unstripped and 13,869,088 bytes stripped.  Reproducible
evidence is in `evidence/bison-3.8.2-oracle.json`,
`evidence/bison-3.8.2-normalization.json`,
`evidence/bison-3.8.2-translation.json`,
`evidence/bison-3.8.2-hybrid.json`, and
`evidence/bison-3.8.2-multicall.json`.  Its exact production-only Cppcheck,
GCC, Clang, Flawfinder, and Sparse audit is recorded in
`evidence/bison-3.8.2-static-analysis.json`; Cppcheck reaches all 152 source
files but its `strversion.c` child is bounded after reproducible nontermination,
while GCC successfully replays all 152 exact production compile actions.

curl 8.23.0 has a complete signed canonical oracle for the `curl` tool,
generated `curl-config` interface, and static libcurl runtime.  The deliberate
standalone profile depends only on libc/POSIX threads: external TLS,
compression, SSH, IDN, PSL, LDAP, GSS, HTTP/2, HTTP/3, and libuv libraries are
disabled until their canonical queued libraries are integrated.  It retains
15 built-in protocols (`dict`, `file`, `ftp`, `gopher`, `http`, `imap`, `ipfs`,
`ipns`, `mqtt`, `pop3`, `rtsp`, `smtp`, `telnet`, `tftp`, and `ws`).  GCC and
Clang expose the same exact 240-source production closure across 477 compile
actions each; both pass all 1,601 applicable cases from 2,138 considered
upstream tests.  All 12 deterministic cross-compiler comparisons and focused
Valgrind version/file-transfer gates pass with no errors or retained bytes.
Reproducible evidence is in `evidence/curl-8.23.0-oracle.json`.  Its exact
477-action Cppcheck, GCC, Clang, Flawfinder, and Sparse audit is recorded in
`evidence/curl-8.23.0-static-analysis.json`; GCC successfully replays every
configured action and Sparse completes without parser errors.  Deterministic
one-file normalization exports `rustbox_curl_main` while retaining the
standalone wrapper; all 1,601 applicable upstream tests, 12 canonical
differential cases, generated-source comparisons, and both Valgrind paths
remain clean in `evidence/curl-8.23.0-normalization.json`.  No-hole translation
is complete for all 240 production sources with `--fail-on-error` and
`--preserve-unused-functions`.  Stable Rust compiles and archives 239 translated
sources without holes; canonical `lib/mprintf.c` remains the sole C bridge
because stable Rust's sealed variadic ABI cannot express x86_64 SysV
`long double`.  The inactive `f128` and `num-traits` dependencies are removed
from the stable partition.  The exact closure, compiler diagnostics, archive,
pointer inventory, and boundary decision are recorded in
`evidence/curl-8.23.0-c2rust.json`.  The resulting hybrid passes all 12 exact
canonical CLI/file-protocol comparisons and both Valgrind paths with every
allocation freed.  A native in-process `curl-config` frontend matches the
generated canonical script in all 24 option and diagnostic cases;
`evidence/curl-8.23.0-hybrid.json` records both frontends, the one-source C
boundary, and package-independent dynamic dependency surface.  Both names are
now collision-isolated and integrated in the unified multicall executable.
The multicall curl retains all 12 exact canonical CLI/file comparisons,
`curl-config` retains all 24 exact option and diagnostic comparisons, and both
Valgrind paths remain error- and leak-free; this is recorded in
`evidence/curl-8.23.0-multicall.json` and the global multicall evidence.

GNU Inetutils 2.8 is pinned to its canonical signed GNU release and retains
all 16 clients and ten daemons in the no-systemd/no-PAM profile.  Independent
GCC and Clang builds cover the same exact 288-source production closure and
agree on all 52 help/version comparisons across the 26 executables.  Each
upstream suite reports 11 passes, five environmental skips, and the same one
capability-only failure: Docker correctly denies the test's attempt to change
the container hostname.  Four focused Valgrind paths report zero errors.
The oracle and that explicit environmental classification are recorded in
`evidence/inetutils-2.8-oracle.json`.  Deterministic normalization exports all
26 `rustbox_inetutils_*_main` entrypoints while retaining standalone wrappers,
makes one shared `libls` declaration explicit, and preserves the exact file
set.  Both compiler builds retain their complete
288-source closure, both upstream results, 104/104 canonical differential
comparisons, and four clean Valgrind paths.  This is recorded in
`evidence/inetutils-2.8-normalization.json`.  Strict C2Rust translation covers
all 288 production sources with no holes.  Rust 1.99 compiles 287 translated
sources into a stable audit archive; only gnulib's long-double variadic
extractor remains canonical C because Rust's sealed `VaArgSafe` trait cannot
represent that ABI operation.  The archive contains all 26 unique entrypoint
symbols, while its 132 cross-program declaration clashes explicitly show why
the formerly separate programs must be partitioned before hybrid parity and
multicall linkage.  This boundary and the raw-pointer inventory are recorded
in `evidence/inetutils-2.8-c2rust.json`.
The first program-scoped slice—`dnsdomainname`, `hostname`, `logger`, and
`whois`—uses the exact 20-, 24-, 22-, and 20-source canonical linker closures.
All four stable Rust hybrids have no translation holes or C residue, pass
22/22 exact behavioral comparisons and four clean Valgrind runs, and remain
separate until all 26 programs are ready for collision-isolated multicall
linkage.  This is recorded in
`evidence/inetutils-2.8-hybrid-small-01.json`.
The second slice adds `rexec`, `tftp`, `traceroute`, `ifconfig`, `ping`, and
`ping6`.  Its exact linker-map closures contain 147 source instances (52
unique sources), including every directly linked multi-object component of
`ifconfig`, `ping`, and `ping6`.  All six no-hole, zero-C-residue stable Rust
hybrids pass 38/38 exact non-network canonical comparisons and six clean
Valgrind paths.  This brings program-scoped parity to 10/26 and is recorded in
`evidence/inetutils-2.8-hybrid-small-02.json`.
The remaining client slice—`rcp`, `rlogin`, `rsh`, `ftp`, `talk`, and
`telnet`—covers 159 source instances (71 unique sources), passes 33/33 exact
canonical comparisons including offline FTP and Telnet command loops, and has
six clean Valgrind paths.  Telnet retains canonical `lib/printf-args.c` as the
same one-source long-double variadic ABI boundary documented by the full audit;
all other sources are stable Rust and no translation holes remain.  All 16
Inetutils clients now have program-scoped hybrid parity, recorded in
`evidence/inetutils-2.8-hybrid-clients-03.json`; the ten daemons remain.
The daemon slice completes `inetd`, `rexecd`, `rlogind`, `rshd`, `syslogd`,
`tftpd`, `uucpd`, `ftpd`, `talkd`, and `telnetd`.  Their exact closures cover
269 source instances (86 unique sources), all ten stable Rust hybrids compile
without holes or C residue, and they pass 40/40 exact canonical CLI comparisons
plus ten clean Valgrind paths.  All 26 Inetutils programs now have separate
program-scoped hybrid parity.  Each program's formerly global symbol surface is
now privately namespaced and all 26 are linked into the unified multicall.
Every one of the preceding 133 differential cases passes through Rustbox, as do
26 multicall Valgrind version paths; the complete 764-case cross-package
dispatcher audit also remains exact.  The daemon and final integration evidence
are `evidence/inetutils-2.8-hybrid-daemons-04.json` and
`evidence/inetutils-2.8-multicall.json`.

## Work queue after util-linux

This queue starts only after all in-scope util-linux applets reach canonical
parity and the completed Coreutils and util-linux translations are linked and
verified together as the single `rustbox` multicall executable.  That gate is
now satisfied.
This ordering is from lower to higher estimated translation and integration
complexity; build dependencies may be prepared earlier when a queued package
requires them.  Names include canonical installed aliases, but not examples or
test-only binaries.  The duplicate `gzip` request is represented once.

Standalone library-only work stays isolated and does not block the utility
queue.  Zlib 1.4 is complete at canonical parity as an isolated stable Rust
library; its final shared/static linkage remains deferred.  Readline's
library-only tranche is likewise deferred until a utility consumer requires
it.  Libraries that are inseparable from an installed utility may be built and
verified with that utility, but executable integration remains the priority.

Library-only checkpoints (outside the active utility order):

- [x] zlib 1.4 — isolated stable Rust library at canonical parity; no
  installed applet (`minigzip` is an example/test helper).
- [ ] Readline — isolated `readline` and `history` libraries; no canonical
  installed applet (`rlfe` remains an example).

1. Small and single-purpose utilities:
   - [x] pkgconf 3.0.11 — `pkgconf`, its compatible `pkg-config` alias,
     `bomtool`, `pccritic`, and `spdxtool`; use this maintained implementation
     instead of the dormant freedesktop pkg-config 0.29.2 codebase.
   - [x] M4 1.4.21 — `m4`; integrated at canonical parity.
   - [x] File 5.48 — `file`; integrated at canonical parity.
   - [x] GNU patch 2.8 — `patch`; integrated at canonical parity.
   - [x] GNU sed 4.10 — `sed`; integrated at canonical parity.
   - [x] Diffutils 3.12 — `cmp`, `diff`, `diff3`, `sdiff`; integrated at
     canonical parity.
   - [x] Grep 3.12 — `grep`, `egrep`, `fgrep`; integrated at canonical parity.
   - [x] bc 1.08.2 / dc 1.5.2 — `bc`, `dc`; integrated at canonical parity.
   - [x] attr 2.6.0 — `attr`, `getfattr`, `setfattr`; integrated at canonical
     parity.
   - [x] acl 2.4.0 — `chacl`, `getfacl`, `setfacl`; integrated at canonical
     parity.
   - [x] LZ4 1.11.1 — `lz4`, `lz4c`, `lz4cat`, `unlz4`; integrated at
     canonical parity.
2. Compression, archive, and terminal foundations:
   - [x] GNU Gzip 1.14 — translated hybrid at canonical parity; native `gzip`,
     `gunzip`, `zcat`, `uncompress`, `zcmp`, `zdiff`, `zforce`, `zgrep`,
     `zegrep`, `zfgrep`, `zless`, `zmore`, `znew`, and `gzexe` integrated.
   - [x] XZ Utils 5.8.4 — signed canonical oracle, normalization, static audit,
     complete stable translation, and multicall integration finished for all 23 names:
     `xz`, `unxz`, `xzcat`, `lzma`, `unlzma`, `lzcat`, `xzdec`, `lzmadec`,
     `lzmainfo`, `xzcmp`, `xzdiff`, `xzegrep`, `xzfgrep`, `xzgrep`, `xzless`,
     `xzmore`, `lzcmp`, `lzdiff`, `lzegrep`, `lzfgrep`, `lzgrep`, `lzless`, and
     `lzmore`; all native frontends are internal and canonical parity is complete.
   - [x] zstd 1.5.7 — canonical checksum oracle, five-tool audit, verified
     portable-C normalization, complete no-hole stable translation, and
     hybrid parity finished for `zstd`, `zstdmt`, `unzstd`, `zstdcat`,
     `zstdgrep`, and `zstdless`; multicall integration is complete.
   - [x] GNU tar 1.35 — `tar`, `rmt`; translated hybrid and unified multicall
     integration at canonical parity with internal translated ACL linkage.
   - [x] Ncurses 6.6 — signed canonical oracle complete for `captoinfo`,
     `clear`, `infocmp`, `infotocap`, `tabs`, `tic`, `toe`, `tput`, `tset`,
     `reset`, and generated `ncursesw6-config`; shared/static `ncursesw`,
     `panelw`, `formw`, `menuw`, `tinfow`, and `ticw` are included.  Static
     audit, deterministic normalization, complete stable translation,
     ten-name hybrid parity, and unified multicall integration are complete;
     the one
     sanitizer-confirmed signed-shift defect is removed with byte-identical
     terminfo output.  All 27 multicall differential cases and all ten
     multicall Valgrind version paths pass.
   - [x] Less 710 — canonical `less` and private-runtime `lessecho`; full
     translation, standalone hybrid parity, and unified multicall integration
     are complete.  Upstream removed the standalone
     `lesskey` program in version 706 and now parses lesskey source directly
     inside `less`, so it is intentionally not resurrected.
3. Multi-tool text processing and source generators:
   - [x] GNU Findutils 4.10.0 — signed canonical GCC/Clang/sanitizer oracle
     and deterministic normalization complete for `find`, `xargs`, `locate`,
     and `updatedb`; 76/76 canonical-versus-normalized differential cases
     pass.  The sanitizer-confirmed LOCATE02 signed-shift defect is removed
     with defined arithmetic, and all four compiled programs export multicall
     entrypoints while retaining standalone wrappers.  Complete no-hole
     translation, stable reachable compilation, four-program hybrid parity,
     Valgrind verification, native in-binary `updatedb`, and unified multicall
     integration all pass.
   - [x] Gawk 5.4.0 — `gawk` and `awk` have complete no-hole stable
     translation and unified multicall parity; the installed `gawkbug` shell
     workflow is replaced by a native in-binary frontend with canonical
     editor, mailer, and dead-letter recovery parity.
   - [x] Flex 2.6.4 — signed canonical release and full oracle complete for
     `flex` and upstream's `flex++` link; GCC, Clang, and ASan/UBSan each pass
     all 114 upstream tests, and all 14 independent compiler/generator cases
     pass.  Deterministic one-file normalization preserves another 228
     upstream test passes and all 14 canonical differential cases, exports the
     multicall entrypoint, and removes the three canonical early-exit `scanopt`
     leaks with zero lost bytes on help, version, and error paths.  Its exact
     21-source production closure has a complete no-hole stable translation.
     The translated hybrid passes all 114 upstream tests, all 14 generator and
     scanner comparisons, three native `flex++`/`lex` frontend comparisons,
     and leak-free help, version, and error exits.  Unified multicall
     integration is complete for `flex`, `flex++`, and native `lex`; all 764
     dispatcher comparisons and all 14,022 prior batch regressions pass.
   - [x] Bison 3.8.2 — `bison`, `yacc`; signed canonical oracle, deterministic
     normalization, complete no-hole stable translation, embedded C/C++
     resource closure, native yacc frontend, and unified multicall parity are
     complete.  D and Java output remain explicitly out of scope.
4. Network-facing suites:
   - [x] curl 8.23.0 — `curl`, native `curl-config`, and the static translated
     libcurl runtime are collision-isolated in the unified multicall binary.
     The deliberately dependency-free profile retains 15 built-in protocols;
     optional TLS/compression protocols remain queued with their canonical
     libraries.
   - [x] Inetutils 2.8 — signed 26-executable canonical oracle, deterministic
     26-entrypoint normalization, complete 288-source no-hole translation, and
     stable compile audit, all 26 program-scoped hybrids at canonical parity,
     and collision-isolated multicall integration are complete.  Clients:
     `dnsdomainname`, `ftp`,
     `hostname`, `ifconfig`, `logger`,
     `ping`, `ping6`, `rcp`, `rexec`, `rlogin`, `rsh`, `talk`, `telnet`,
     `tftp`, `traceroute`, `whois`; and canonical daemons `ftpd`, `inetd`,
     `rexecd`, `rlogind`, `rshd`, `syslogd`, `talkd`, `telnetd`, `tftpd`,
     `uucpd`.
5. Large Linux system suites:
   - [x] Kmod 34.3 — `kmod` and its installed `depmod`, `insmod`, `lsmod`,
     `modinfo`, `modprobe`, and `rmmod` compatibility links, plus the shared
     `libkmod` runtime.  Its signed 26-source canonical oracle is complete:
     GCC and Clang each pass all 16 upstream tests, all 25 independent command
     and module-fixture comparisons agree, seven Valgrind paths are clean, and
     five production-only analyzer passes complete.  Deterministic normalization
     exports the shared `rustbox_kmod_main` engine while retaining standalone
     dispatch; GCC and Clang each preserve all 16 tests, all 50 compiler-specific
     canonical comparisons pass, and seven normalized Valgrind paths are clean.
     All 26 production sources now have a complete, no-hole stable Rust
     translation with no canonical C residue.  The seven command names are
     collision-isolated in the unified multicall executable, pass all 25 command
     and module-fixture comparisons again, and are Valgrind-clean.  XZ, zlib, and
     zstd module decompression remains available through the canonical libraries.
   - [x] Procps-ng 4.0.7 — `free`, `hugetop`, `kill`, `pgrep`, `pidof`,
     `pidwait`, `pkill`, `pmap`, `ps`, `pwdx`, `skill`, `slabtop`, `snice`,
     `sysctl`, `tload`, `top`, `uptime`, `vmstat`, `w`, `watch`, plus the
     shared `libproc2` runtime.  The signed canonical 4.0.7 oracle is complete
     with systemd, elogind, and SELinux disabled while Ncurses and the optional
     `skill`/`snice` pair remain enabled.  GCC and Clang each pass 158 DejaGNU
     command checks and eight unit checks; all 51 independent public-interface
     comparisons agree, all 49 production sources complete five analyzer
     passes, and all 20 version paths have recorded Valgrind behavior.  Upstream
     `sysctl --version` retains its canonical 16-byte exit leak; the other 19
     paths are clean.  Deterministic normalization now exports 17 engines for
     all 20 programs while preserving standalone dispatch.  GCC and Clang each
     retain all 166 upstream passes, all 102 compiler-specific canonical
     comparisons pass, every expected exported definition is unique, and all
     20 normalized resource paths match the canonical allocation baseline.  A
     mechanical portability pass also replaces all three GNU computed-goto
     tables with enum-and-switch dispatch: 34 `readproc` status actions, 27
     `ps` personalities, and 37 GNU long options.  These are rechecked by the
     complete normalized matrix.  Strict C2Rust translation now covers all 49
     production sources with no holes or canonical C residue.  Three asserted
     representation repairs and two isolated cross-program export collisions
     produce a complete release archive while preserving all 29 thread-local
     attributes.  All 17 engines link behind the 20 command names and pass all
     51 canonical hybrid comparisons; their resource behavior also matches the
     canonical baseline (including `sysctl`'s existing 16-byte exit leak).
     Unified Rustbox integration is complete: 422 Procps symbols are privately
     namespaced, all 51 canonical comparisons pass through the combined binary,
     and all 20 resource paths retain their canonical allocation behavior.
     GNU Coreutils keeps the unqualified `kill` and `uptime` names;
     `procps-kill` and `procps-uptime` explicitly select Procps-ng.  Exact
     evidence is recorded in `evidence/procps-ng-4.0.7-multicall.json` and
     `evidence/rustbox-multicall.json`.
   - [x] Shadow 4.20.4 — `chage`, `chfn`, `chgpasswd`, `chpasswd`, `chsh`,
     `faillog`, `getsubids`, `gpasswd`, `groupadd`, `groupdel`, `groupmod`,
     `grpck`, `grpconv`, `grpunconv`, `lastlog`, `login`, `newgidmap`,
     `newgrp`, `newuidmap`, `newusers`, `nologin`, `passwd`, `pwck`, `pwconv`,
     `pwunconv`, `su`, `useradd`, `userdel`, `usermod`, `vipw`, and the
     installed `sg` and `vigr` compatibility links, plus `libshadow` and
     `libsubid`.  Use the canonical `shadow-maint/shadow` release with SELinux
     and systemd integration disabled; separately verify duplicate public
     names supplied by util-linux before choosing final dispatcher precedence.
     Version 4.20.4 supersedes the initially queued 4.20.3 and includes the
     upstream `newuidmap`/`newgidmap` security fixes.
     The signed canonical oracle covers the exact 201-source production
     closure with independent GCC and Clang builds, both upstream unit suites,
     every public help/version surface, and isolated prefix-root mutations of
     synthetic passwd/group databases.  Normalization and translation follow
     only after that oracle checkpoint is committed.  Deterministic
     normalization now exports all 30 real entrypoint engines while retaining
     standalone wrappers and the canonical `sg`/`vigr` aliases.  Both compiler
     builds, all 16 unit-test runs, all 158 canonical comparisons, and all 32
     resource paths match their oracle baselines.  Exact evidence is recorded
     in `evidence/shadow-4.20.4-oracle.json` and
     `evidence/shadow-4.20.4-normalization.json`.  The first strict translator
     probe exposed unsupported C11 `_Generic` selections rather than emitting
     holes; those compile-time selections are now deterministically lowered to
     their target-ABI C calls.  The next probe exposed auto-typed pointer-span
     helpers; these now use single-evaluation concrete inline functions.  The
     resulting 49-file normalized scope has passed the same complete gates.
     Strict translation completes all 196 selected sources without holes,
     excluding only five named non-installed helper executables.  The complete
     generated crate now type-checks and release-builds after 22 asserted ABI
     representation repairs across 13 files; the repair script always starts
     from the untouched strict-translation output and records every changed
     site and before/after digest.  The 32-name translated hybrid exposes all
     30 real engines exactly once, passes all 79 canonical comparisons and
     matches all 32 canonical resource profiles (including the known
     `gpasswd` baseline).  It is 712,056 bytes stripped.  Translation, unsafe
     inventory, linkage, size, and hybrid evidence is recorded in
     `evidence/shadow-4.20.4-c2rust.json`.  Unified multicall integration is
     complete: 265 Shadow symbols are privately namespaced and the 211
     byte-identical Rust runtime archive members shared with Procps-ng are
     coalesced exactly, without permitting duplicate definitions.  All 79
     comparisons and all 32 canonical resource profiles pass through Rustbox;
     util-linux retains precedence for its eight colliding names, exposed for
     Shadow through `shadow-` aliases.  Exact evidence is recorded in
     `evidence/shadow-4.20.4-multicall.json` and
     `evidence/rustbox-multicall.json`.
   - [x] IPRoute2 7.3.0 — `arpd`, `bridge`, `ctstat`, `dcb`, `devlink`,
     `dpll`, `genl`, `ifstat`, `ip`, `lnstat`, `netshaper`, `nstat`, `rdma`,
     `routel`, `rtacct`, `rtmon`, `rtstat`, `ss`, `tc`, `tipc`, and `vdpa`.
     The current signed kernel.org release no longer installs the former
     `ifcfg`, `routef`, or `rtpr` scripts; it adds the canonical `dpll` and
     `netshaper` programs.  Its 21-name oracle comprises 18 native engines,
     two `lnstat` aliases, and the Python `routel` frontend.  Independent GCC
     and Clang builds cover the same 264 compiled sources (260 production
     utility sources after excluding four netem table generators), all 63
     public comparisons match, and all 20 native resource paths are clean.
     Both isolated privileged suites pass 18/19 tests; the identical
     `bareudp` failure is a documented Docker-host kernel limitation.  The
     five-tool static-analysis baseline and exact signed-source evidence are
     recorded in `evidence/iproute2-7.3.0-oracle.json`.  Deterministic
     normalization changes the 18 native entrypoint source files, exports one
     unique multicall ABI per engine, and retains standalone wrappers.  It
     additionally expands C2Rust-incompatible GNU omitted-middle pointer
     conditionals with explicit single-evaluation temporaries; because two of
     those files also own entrypoints, the 29 transformations touch
     exactly 27 unique source files.
     Both normalized compilers again pass all 63 public comparisons, all 20
     native resource paths, and the same 18/19 upstream tests.  Exact scope
     and before/after hashes are recorded in
     `evidence/iproute2-7.3.0-normalization.json`.
     Exact linker-map closures then split those engines into 18 independent
     C2Rust crates: 460 source occurrences over 261 unique production sources.
     All 496 generated Rust files (1,115,530 raw lines and 265,323 raw-pointer
     type occurrences) translate without holes, type-check, and release-build
     after 46 asserted representation repairs.  The 18 standalone hybrids pass
     all 54 canonical CLI comparisons and 18 Valgrind paths.  Per-engine
     archives, binaries, link maps, symbols, repairs, and hashes are recorded
     in `evidence/iproute2-7.3.0-program-hybrids.json`.
     Unified integration exposes all 21 names, privately renames 8,308 engine
     symbols across 18 namespaces, and replaces Python `routel` with an
     in-process native frontend.  All 66 global comparisons and 21 Valgrind
     paths pass; `evidence/iproute2-7.3.0-multicall.json` records the exact
     binary, map, entrypoint, dispatch, and resource evidence.
   - [x] E2fsprogs 1.47.4 — `badblocks`, `chattr`, `compile_et`, `debugfs`,
     `dumpe2fs`, `e2freefrag`, `e2fsck`, `e2image`, `e2initrd_helper`,
     `e2label`, `e2mmpstatus`, `e2scrub`, `e2scrub_all`, `e2undo`, `e4crypt`,
     `e4defrag`, `filefrag`, `fsck`, `fsck.ext2`, `fsck.ext3`, `fsck.ext4`,
     `fuse2fs`, `logsave`, `lsattr`, `mk_cmds`, `mke2fs`, `mkfs.ext2`,
     `mkfs.ext3`, `mkfs.ext4`, `mklost+found`, `resize2fs`, and `tune2fs`.
     The signed oracle deliberately uses util-linux's canonical `findfs`,
     `blkid`, and UUID tools rather than duplicating them here.  Deterministic
     normalization exports 20 unique native engines covering 28 ELF names;
     the other four installed names are upstream scripts.  GCC and Clang have
     identical 232-source production closures, each matches its signed oracle
     in 96/96 public comparisons, and the normalized builds match each other
     in another 96/96.  Each full upstream suite passes 396 tests and skips
     ten; the one identical failure is the documented Docker backing-storage
     allocation artifact.  All 28 ELF Valgrind paths, four script syntax
     gates, and 40 exported-symbol checks pass.  Exact evidence is in
     `evidence/e2fsprogs-1.47.4-normalization.json`.
     The four upstream scripts are also replaced by native C ABI frontends.
     `compile_et` and `mk_cmds` embed the signed upstream awk/sed templates and
     reproduce generated files byte-for-byte; `e2scrub` and `e2scrub_all`
     implement the mount, journal, LVM snapshot, two-stage fsck, marking,
     cleanup, retry, and optional trim orchestration without a shell or Python.
     All 48 canonical CLI/generator comparisons—including isolated fresh
     generation and metadata-preserving repeat runs—and eight deterministic
     canonical-versus-native fake-LVM flows pass, as do four Valgrind paths
     and zero-diagnostic Cppcheck, GCC analyzer, and Clang analyzer gates.
     Real block-device mutation is deliberately not run.  Systemd integration
     is omitted by policy; narrow exec fallbacks remain for the external LVM
     commands, udev settling, and fstrim until those suites enter scope.  See
     `evidence/e2fsprogs-1.47.4-script-frontends.json`.
     Exact linker-map closures split the native programs into 20 independent
     translations: 1,061 Rust files, 4,171,263 raw lines, 401,012 raw-pointer
     type occurrences, zero holes, and 25 asserted repairs.  All 20 Cargo
     checks and release archives pass; their 28 public ELF names match the
     canonical oracle in 112/112 standalone cases with 20 clean Valgrind
     paths.  Unified integration exposes all 32 names, preserves util-linux
     ownership of `fsck` through the explicit `e2fsprogs-fsck` spelling,
     removes 3,966 byte-identical runtime members, and privately renames 8,979
     symbols across 20 namespaces.  All 112 global canonical comparisons,
     32 global Valgrind paths, and the complete 884-case prior-package
     regression pass.  Exact translation and global evidence is in
     `evidence/e2fsprogs-1.47.4-program-hybrids.json` and
     `evidence/e2fsprogs-1.47.4-multicall.json`.

## Applet inventory

This list is generated from the pinned upstream build definitions by
`scripts/generate_inventory.py`.  Keep it current as each applet advances from
inventory through normalization, translation, integration, and canonical-test
parity.

<!-- BEGIN APPLET INVENTORY -->

### GNU Coreutils 9.12 (108)

- [x] `[` — hybrid canonical parity; repair score 7
- [x] `arch` — hybrid canonical parity; repair score 5
- [x] `b2sum` — hybrid canonical parity; repair score 7
- [x] `base32` — hybrid canonical parity; repair score 7
- [x] `base64` — hybrid canonical parity; repair score 5
- [x] `basename` — hybrid canonical parity; repair score 5
- [x] `basenc` — hybrid canonical parity; repair score 7
- [x] `cat` — hybrid canonical parity; repair score 5
- [ ] `chcon` — excluded by the no-SELinux policy
- [x] `chgrp` — hybrid canonical parity; repair score 5
- [x] `chmod` — hybrid canonical parity; repair score 7
- [x] `chown` — hybrid canonical parity; repair score 7
- [x] `chroot` — hybrid canonical parity; repair score 7
- [x] `cksum` — hybrid canonical parity; repair score 5
- [x] `comm` — hybrid canonical parity; repair score 5
- [x] `cp` — hybrid canonical parity; repair score 7
- [x] `csplit` — hybrid canonical parity; repair score 7
- [x] `cut` — hybrid canonical parity; repair score 7
- [x] `date` — hybrid canonical parity; repair score 7
- [x] `dd` — hybrid canonical parity; repair score 7
- [x] `df` — hybrid canonical parity; repair score 7
- [x] `dir` — hybrid canonical parity; repair score 5
- [x] `dircolors` — hybrid canonical parity; repair score 5
- [x] `dirname` — hybrid canonical parity; repair score 5
- [x] `du` — hybrid canonical parity; repair score 7
- [x] `echo` — hybrid canonical parity; repair score 5
- [x] `env` — hybrid canonical parity; repair score 7
- [x] `expand` — hybrid canonical parity; repair score 7
- [x] `expr` — hybrid canonical parity; repair score 7
- [x] `factor` — hybrid canonical parity; repair score 5
- [x] `false` — hybrid canonical parity; repair score 3
- [x] `fmt` — hybrid canonical parity; repair score 5
- [x] `fold` — hybrid canonical parity; repair score 7
- [x] `groups` — hybrid canonical parity; repair score 5
- [x] `head` — hybrid canonical parity; repair score 7
- [x] `hostid` — hybrid canonical parity; repair score 5
- [x] `hostname` — hybrid canonical parity; repair score 5
- [x] `id` — hybrid canonical parity; repair score 7
- [x] `install` — hybrid canonical parity; repair score 7
- [x] `join` — hybrid canonical parity; repair score 7
- [x] `kill` — hybrid canonical parity; repair score 7
- [x] `link` — hybrid canonical parity; repair score 5
- [x] `ln` — hybrid canonical parity; repair score 7
- [x] `logname` — hybrid canonical parity; repair score 5
- [x] `ls` — hybrid canonical parity; repair score 7
- [x] `md5sum` — hybrid canonical parity; repair score 5
- [x] `mkdir` — hybrid canonical parity; repair score 7
- [x] `mkfifo` — hybrid canonical parity; repair score 5
- [x] `mknod` — hybrid canonical parity; repair score 5
- [x] `mktemp` — hybrid canonical parity; repair score 5
- [x] `mv` — hybrid canonical parity; repair score 7
- [x] `nice` — hybrid canonical parity; repair score 5
- [x] `nl` — hybrid canonical parity; repair score 5
- [x] `nohup` — hybrid canonical parity; repair score 5
- [x] `nproc` — hybrid canonical parity; repair score 5
- [x] `numfmt` — hybrid canonical parity; repair score 5
- [x] `od` — hybrid canonical parity; repair score 5
- [x] `paste` — hybrid canonical parity; repair score 7
- [x] `pathchk` — hybrid canonical parity; repair score 5
- [x] `pinky` — hybrid canonical parity; repair score 5
- [x] `pr` — hybrid canonical parity; repair score 7
- [x] `printenv` — hybrid canonical parity; repair score 5
- [x] `printf` — hybrid canonical parity; repair score 5
- [x] `ptx` — hybrid canonical parity; repair score 7
- [x] `pwd` — hybrid canonical parity; repair score 5
- [x] `readlink` — hybrid canonical parity; repair score 5
- [x] `realpath` — hybrid canonical parity; repair score 5
- [x] `rm` — hybrid canonical parity; repair score 7
- [x] `rmdir` — hybrid canonical parity; repair score 7
- [ ] `runcon` — excluded by the no-SELinux policy
- [x] `seq` — hybrid canonical parity; repair score 5
- [x] `sha1sum` — hybrid canonical parity; repair score 5
- [x] `sha224sum` — hybrid canonical parity; repair score 5
- [x] `sha256sum` — hybrid canonical parity; repair score 5
- [x] `sha384sum` — hybrid canonical parity; repair score 5
- [x] `sha512sum` — hybrid canonical parity; repair score 5
- [x] `shred` — hybrid canonical parity; repair score 7
- [x] `shuf` — hybrid canonical parity; repair score 5
- [x] `sleep` — hybrid canonical parity; repair score 5
- [x] `sort` — hybrid canonical parity; repair score 7
- [x] `split` — hybrid canonical parity; repair score 7
- [x] `stat` — hybrid canonical parity; repair score 7
- [x] `stdbuf` — hybrid canonical parity; repair score 5
- [x] `stty` — hybrid canonical parity; repair score 7
- [x] `sum` — hybrid canonical parity; repair score 7
- [x] `sync` — hybrid canonical parity; repair score 5
- [x] `tac` — hybrid canonical parity; repair score 5
- [x] `tail` — hybrid canonical parity; repair score 7
- [x] `tee` — hybrid canonical parity; repair score 7
- [x] `test` — hybrid canonical parity; repair score 7
- [x] `timeout` — hybrid canonical parity; repair score 5
- [x] `touch` — hybrid canonical parity; repair score 7
- [x] `tr` — hybrid canonical parity; repair score 7
- [x] `true` — hybrid canonical parity; repair score 3
- [x] `truncate` — hybrid canonical parity; repair score 5
- [x] `tsort` — hybrid canonical parity; repair score 5
- [x] `tty` — hybrid canonical parity; repair score 5
- [x] `uname` — hybrid canonical parity; repair score 7
- [x] `unexpand` — hybrid canonical parity; repair score 7
- [x] `uniq` — hybrid canonical parity; repair score 5
- [x] `unlink` — hybrid canonical parity; repair score 5
- [x] `uptime` — hybrid canonical parity; repair score 5
- [x] `users` — hybrid canonical parity; repair score 5
- [x] `vdir` — hybrid canonical parity; repair score 5
- [x] `wc` — hybrid canonical parity; repair score 5
- [x] `who` — hybrid canonical parity; repair score 7
- [x] `whoami` — hybrid canonical parity; repair score 5
- [x] `yes` — hybrid canonical parity; repair score 5

### util-linux 2.42.4 (155)

- [x] `addpart` — hybrid canonical parity; repair score 5
- [x] `agetty` — hybrid canonical parity; repair score 5
- [x] `bits` — hybrid canonical parity; repair score 3
- [x] `blkdiscard` — hybrid canonical parity; repair score 3
- [x] `blkid` — hybrid canonical parity; repair score 5
- [x] `blkpr` — hybrid canonical parity; repair score 5
- [x] `blkzone` — hybrid canonical parity; repair score 5
- [x] `blockdev` — hybrid canonical parity; repair score 5
- [x] `cal` — hybrid canonical parity; repair score 5
- [x] `cfdisk` — hybrid canonical parity; repair score 5
- [x] `chcpu` — hybrid canonical parity; repair score 5
- [x] `chfn` — hybrid canonical parity; repair score 5
- [x] `chmem` — hybrid canonical parity; repair score 5
- [x] `choom` — hybrid canonical parity; repair score 3
- [x] `chrt` — hybrid canonical parity; repair score 5
- [x] `chsh` — hybrid canonical parity; repair score 3
- [x] `col` — hybrid canonical parity; repair score 5
- [x] `colcrt` — hybrid canonical parity; repair score 3
- [x] `colrm` — hybrid canonical parity; repair score 3
- [x] `column` — hybrid canonical parity; repair score 5
- [x] `copyfilerange` — hybrid canonical parity; repair score 3
- [x] `coresched` — hybrid canonical parity; repair score 5
- [x] `ctrlaltdel` — hybrid canonical parity; repair score 3
- [x] `delpart` — hybrid canonical parity; repair score 5
- [x] `dmesg` — hybrid canonical parity; repair score 5
- [x] `eject` — hybrid canonical parity; repair score 5
- [x] `enosys` — hybrid canonical parity; repair score 5
- [x] `exch` — hybrid canonical parity; repair score 3
- [x] `fadvise` — hybrid canonical parity; repair score 3
- [x] `fallocate` — hybrid canonical parity; repair score 5
- [x] `fdformat` — hybrid canonical parity; repair score 3
- [x] `fdisk` — hybrid canonical parity; repair score 5
- [x] `fincore` — hybrid canonical parity; repair score 5
- [x] `findfs` — hybrid canonical parity; repair score 5
- [x] `findmnt` — hybrid canonical parity; repair score 5
- [x] `flock` — hybrid canonical parity; repair score 5
- [x] `fsck` — hybrid canonical parity; repair score 5
- [x] `fsck.cramfs` — hybrid canonical parity; repair score 5
- [x] `fsck.minix` — hybrid canonical parity; repair score 5
- [x] `fsfreeze` — hybrid canonical parity; repair score 5
- [x] `fstrim` — hybrid canonical parity; repair score 5
- [x] `getino` — hybrid canonical parity; repair score 3
- [x] `getopt` — hybrid canonical parity; repair score 5
- [x] `hardlink` — hybrid canonical parity; repair score 5
- [x] `hexdump` — hybrid canonical parity; repair score 5
- [x] `hwclock` — hybrid canonical parity; repair score 5
- [x] `i386` — hybrid canonical parity; repair score 3
- [x] `ia64` — hybrid canonical parity; repair score 3
- [x] `ionice` — hybrid canonical parity; repair score 3
- [x] `ipcmk` — hybrid canonical parity; repair score 3
- [x] `ipcrm` — hybrid canonical parity; repair score 5
- [x] `ipcs` — hybrid canonical parity; repair score 5
- [x] `irqtop` — hybrid canonical parity; repair score 5
- [x] `isosize` — hybrid canonical parity; repair score 5
- [x] `kill` — hybrid canonical parity; repair score 5
- [x] `last` — hybrid canonical parity; repair score 5
- [x] `lastb` — hybrid canonical parity; repair score 5
- [ ] `lastlog2` — excluded by the no-PAM-lastlog2 / no-SQLite policy (classic Shadow `lastlog` integrated)
- [x] `ldattach` — hybrid canonical parity; repair score 5
- [x] `line` — hybrid canonical parity; repair score 3
- [x] `linux32` — hybrid canonical parity; repair score 3
- [x] `linux64` — hybrid canonical parity; repair score 3
- [x] `logger` — hybrid canonical parity; repair score 5
- [x] `login` — hybrid canonical parity; repair score 5
- [x] `look` — hybrid canonical parity; repair score 3
- [x] `losetup` — hybrid canonical parity; repair score 5
- [x] `lsblk` — hybrid canonical parity; repair score 5
- [x] `lsclocks` — hybrid canonical parity; repair score 5
- [x] `lscpu` — hybrid canonical parity; repair score 5
- [x] `lsfd` — hybrid canonical parity; repair score 5
- [x] `lsipc` — hybrid canonical parity; repair score 5
- [x] `lsirq` — hybrid canonical parity; repair score 3
- [x] `lslocks` — hybrid canonical parity; repair score 5
- [x] `lslogins` — hybrid canonical parity; repair score 5
- [x] `lsmem` — hybrid canonical parity; repair score 5
- [x] `lsns` — hybrid canonical parity; repair score 5
- [x] `mcookie` — hybrid canonical parity; repair score 3
- [x] `mesg` — hybrid canonical parity; repair score 5
- [x] `mips` — hybrid canonical parity; repair score 3
- [x] `mips32` — hybrid canonical parity; repair score 3
- [x] `mips64` — hybrid canonical parity; repair score 3
- [x] `mkfs` — hybrid canonical parity; repair score 5
- [x] `mkfs.bfs` — hybrid canonical parity; repair score 5
- [x] `mkfs.cramfs` — hybrid canonical parity; repair score 5
- [x] `mkfs.minix` — hybrid canonical parity; repair score 5
- [x] `mkswap` — hybrid canonical parity; repair score 5
- [x] `more` — hybrid canonical parity; repair score 5
- [x] `mount` — hybrid canonical parity; repair score 5
- [x] `mountpoint` — hybrid canonical parity; repair score 3
- [x] `namei` — hybrid canonical parity; repair score 5
- [x] `newgrp` — hybrid canonical parity; repair score 3
- [x] `nologin` — hybrid canonical parity; repair score 5
- [x] `nsenter` — hybrid canonical parity; repair score 5
- [x] `parisc` — hybrid canonical parity; repair score 3
- [x] `parisc32` — hybrid canonical parity; repair score 3
- [x] `parisc64` — hybrid canonical parity; repair score 3
- [x] `partx` — hybrid canonical parity; repair score 5
- [x] `pg` — hybrid canonical parity; repair score 5
- [x] `pipesz` — hybrid canonical parity; repair score 3
- [x] `pivot_root` — hybrid canonical parity; repair score 5
- [x] `ppc` — hybrid canonical parity; repair score 3
- [x] `ppc32` — hybrid canonical parity; repair score 3
- [x] `ppc64` — hybrid canonical parity; repair score 3
- [x] `prlimit` — hybrid canonical parity; repair score 5
- [x] `raw` — hybrid canonical parity; repair score 3
- [x] `readprofile` — hybrid canonical parity; repair score 5
- [x] `rename` — hybrid canonical parity; repair score 3
- [x] `renice` — hybrid canonical parity; repair score 3
- [x] `resizepart` — hybrid canonical parity; repair score 5
- [x] `rev` — hybrid canonical parity; repair score 3
- [x] `rfkill` — hybrid canonical parity; repair score 5
- [x] `rtcwake` — hybrid canonical parity; repair score 5
- [x] `runuser` — hybrid canonical parity; repair score 5
- [x] `s390` — hybrid canonical parity; repair score 3
- [x] `s390x` — hybrid canonical parity; repair score 3
- [x] `script` — hybrid canonical parity; repair score 5
- [x] `scriptlive` — hybrid canonical parity; repair score 3
- [x] `scriptreplay` — hybrid canonical parity; repair score 5
- [x] `setarch` — hybrid canonical parity; repair score 3
- [x] `setpgid` — hybrid canonical parity; repair score 3
- [x] `setpriv` — hybrid canonical parity; repair score 5
- [x] `setsid` — hybrid canonical parity; repair score 3
- [x] `setterm` — hybrid canonical parity; repair score 5
- [x] `sfdisk` — hybrid canonical parity; repair score 5
- [x] `sparc` — hybrid canonical parity; repair score 3
- [x] `sparc32` — hybrid canonical parity; repair score 3
- [x] `sparc32bash` — hybrid canonical parity; repair score 3
- [x] `sparc64` — hybrid canonical parity; repair score 3
- [x] `su` — hybrid canonical parity; repair score 5
- [x] `sulogin` — hybrid canonical parity; repair score 5
- [x] `swaplabel` — hybrid canonical parity; repair score 3
- [x] `swapoff` — hybrid canonical parity; repair score 3
- [x] `swapon` — hybrid canonical parity; repair score 5
- [x] `switch_root` — hybrid canonical parity; repair score 3
- [x] `taskset` — hybrid canonical parity; repair score 3
- [x] `tunelp` — hybrid canonical parity; repair score 3
- [x] `uclampset` — hybrid canonical parity; repair score 3
- [x] `ul` — hybrid canonical parity; repair score 5
- [x] `umount` — hybrid canonical parity; repair score 5
- [x] `uname26` — hybrid canonical parity; repair score 3
- [x] `unshare` — hybrid canonical parity; repair score 5
- [x] `utmpdump` — hybrid canonical parity; repair score 3
- [x] `uuidd` — hybrid canonical parity; repair score 5
- [x] `uuidgen` — hybrid canonical parity; repair score 3
- [x] `uuidparse` — hybrid canonical parity; repair score 3
- [x] `vigr` — hybrid canonical parity; repair score 5
- [x] `vipw` — hybrid canonical parity; repair score 3
- [x] `waitpid` — hybrid canonical parity; repair score 3
- [x] `wall` — hybrid canonical parity; repair score 5
- [x] `wdctl` — hybrid canonical parity; repair score 5
- [x] `whereis` — hybrid canonical parity; repair score 5
- [x] `wipefs` — hybrid canonical parity; repair score 5
- [x] `write` — hybrid canonical parity; repair score 5
- [x] `x86_64` — hybrid canonical parity; repair score 3
- [x] `zramctl` — hybrid canonical parity; repair score 5

**Total: 263 applet names.**

<!-- END APPLET INVENTORY -->

