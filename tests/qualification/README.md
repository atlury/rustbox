# Archived command qualification

The archive supplies several different kinds of evidence. Its Rust tests target
POSIX.1-2017 and selected extensions. The XCU inventory targets POSIX.1-2024.
Generated rows can repeat the same invocation thousands of times. A matching
invocation carries no automatic credit for the associated prose or an entire
standard.

## Linux fixture profile

Keep the historical runner and the Linux fixture runner separate. The
[preparation script](prepare_profile.py) checks the hashes of the four
source files it adapts, works on a private copy and emits `changes.diff`
for review. No archived source or original result is replaced.

| Per installation | Original archive | Linux fixture profile |
| --- | ---: | ---: |
| Registered Rust tests | 690/693 | 693/693 |
| Alternate sed suite | 16/41 | 41/41 |
| GNU comparisons | 119/119 | 119/119 |
| Independent checks of disputed cases | 28/28 | 28/28 |
| Standalone scripts | 8/8 | 8/8 |

Both runners used the same full and compact executables in ARM64 and
x86_64 QEMU guests. The original case outcomes matched the preceding
release exactly. The 28 differences between runners are fixture or
expectation changes, with no new credit against the original assertions.

* The original `head --help` test writes to a pipe after spawning the
  command. An early exit can give the test a broken pipe before it
  checks anything. This happened in one x86_64 run. The Linux fixture
  fills the pipe before launch and also verifies that every byte remains
  unread after exit. This adds no credit to the historical result.
* The alternate sed suite expects complete lines. Supply those in 23
  fixtures. [Independent checks](contracts.py) retain unterminated input
  alongside complete lines and compare the results with GNU sed.
  Require success for both forms of in-place editing in both suites.
* Both matching syscall definitions must be printed. The reverse test uses
  the newline from the final hold-space record. Check the actual Rustbox
  version banner without claiming GNU compatibility.
* Declare the AWK file with `--input`, stop the loop on a nonpositive
  read and keep the EOF and reopen assertions. Supply both escaping
  layers for a literal ampersand. Independent checks still cover a
  denied read and the single-escape input.

A Rust test can exit successfully without checking the result. For example,
the archive's `tail -f` test only creates a file. [Additional checks](obligations.py)
require 120 command outcomes and a running file follower in each guest.
They exercise prompt refusal, ownership and permission failures, timestamps,
process selection and priorities, signals, pipes and terminals. The follower
must stay on the original descriptor across a rename, emit appended bytes
and restart at zero after an observed shrink. The checks also reject a
missing input to `tail -n0` and `tail -c0`. This work does not establish
that every assertion elsewhere in the archive is sufficient.

Sixty-three outcomes cover file publication. Test `install`, `install -s`,
cross-filesystem `mv`, `cp` and `cp --remove-destination` with absent,
hard-linked and symbolic-link destinations and three backup policies
(none, simple, numbered). These 45 cases require the expected diagnostic
for a 4 KiB write limit on 24 KiB of data, invalid strip input or a
refused symlink. Compare directory entries, inode numbers and contents.
The other 18 include ownership denial, mode preservation, failed cloning,
hard links, dangling symlinks, recursive copying and no-clobber moves.

[The interleaving check](publication.py) stops the first process once
its private file appears and verifies the window again after SIGSTOP.
A concurrent replacement of the destination with a symlink must make
`cp` fail without changing the link or its target. A second install
must publish complete contents before the first resumes. A competing
creator must survive `mv -n`. A new source inode must survive the old
inode's transfer. Four missed attempts at any window fail the run.
Separate identity checks and rename or unlink calls still leave races.

[Write failures](writes.py) pairs a 4 KiB limit with a successful control
for 14 more commands. Check directory contents and inode numbers after
failed writes by `sort -o`, `sed -i`, `patch`, `tar`, `strip`, `objcopy`,
five decompressors and `zip`. For direct writes by `tee` and `dd`, require
a diagnostic, failure status and the exact 4 KiB prefix. Also check all
of `tee`'s standard output.

In a separate 4 KiB write-limit comparison, both implementations exited
1. GNU coreutils 9.1 left 4 KiB visible through both hard links with
plain `cp`, changed only the destination with `--remove-destination` and
restored the original inode with `-b`. Rustbox preserved both names and
all three original bytes in each case on both targets and profiles.

Prepare the two Linux binaries from the repository root with the same
toolchain and linkers used for the archived driver below.

```sh
python3 tests/qualification/prepare_profile.py "$work/profile"
for arch in aarch64 x86_64; do
  cargo test --frozen --manifest-path "$work/profile/Cargo.toml" \
    --target "$arch-unknown-linux-musl" --release --no-run || exit 1
done
```

Run the [guest procedure](#reproduce) twice, using the archived `posix`
executable first and the matching `profile` executable as /qa/posix
second. Include `obligations.py`, `publication.py` and `writes.py` in both. Pass the resulting logs in pairs.

```sh
python3 tests/qualification/report.py --profile "$OUT" \
  arm.raw arm.adapted x86.raw x86.adapted
```

This writes `profile.csv`. The separate raw comparison still writes
`results.csv` and exits nonzero for the historical failures. Profile mode
also requires the direct checks, properties, guest exit codes and absence
of failed property subprocesses.

## Exact names and behavior

The full installation at `f84ca178` had 310 executable names including
links and dispatchers. The compact installation had 309. The archived
index contains 26,901 rows for 241 of those names on either target.
A missing exact name can still have tests under the engine or alias.

Eight names from the bootstrap overlay had no exact rows. In all four
Linux guest installations, [dispatch checks](../release-mir/port_cases.py)
distinguished egrep from fgrep and checked pkg-config version ordering.
[Stream checks](../release-mir/stream_cases.py) ran gunzip, unxz, unzstd,
xzcat and zstdcat against complete and truncated input. The same checks
cover bunzip2, bzcat, unlz4 and lz4cat. These checks exercise the installed
links and leave the archived counts unchanged.

For a worked example of matching obligations to compiled decisions and
guest observations, see [xargs](../release-mir/README.md#xargs-dispatch-and-child-outcomes).
Its 62 XCU, 101 GNU and 110 HTML rows include overlapping material.
The checks claim only the specific behaviors listed there.

## Installed command sweep

Run [sweep.py](sweep.py) from the repository root with a fresh output directory.
It checks all installed names including aliases and dispatchers. Help, version
and rejected input alone earn no credit. A defined result can be nonzero,
as with `false`. The sweep is separate from the archived 706/734 result.

```sh
python3 tests/qualification/sweep.py "$stage" "$proofs" "$compact" "$packages" \
  "$guests" "$release" "$bind_json" "$gnu_bin" "$out"
```

* For each `arch` in `aarch64 x86_64`, supply `stage/arch/{full,compact}/usr/bin`,
  `proofs/arch/{build,arch.tsv}` and `compact/arch` as in
  [installed builds](../release-mir/README.md#installed-builds). Use Lean on PATH.
* Use `packages/virt-arch`, the release toolchain archives and dependencies
  for the [guest workloads](../rootfs/README.md#boot-and-administration-expansion).
  Supply the reference JSON recorded by [dns.py](../rootfs/dns.py) with BIND
  and a host directory with GNU coreutils.
* Supply a disposable Debian fixture per `guests/arch`. The driver copies
  bin, lib, lib64 if present, etc and usr. Include BusyBox and /bin/sh, Bash,
  /bin/sleep, /bin/echo, GNU sum and cksum, Python 3.11 with its standard
  library and the required shared libraries. Only run the guest scripts
  inside the disposable initramfs.

| Per architecture | Full | Compact |
| --- | ---: | ---: |
| Direct checks in [effects.py](effects.py) | 3,846 | 3,834 |
| Boundary cases replayed in four pairs each | 351 | 350 |
| Successful output cases replayed in four pairs each | 156 | 155 |
| Extra lexical outputs replayed in four pairs each | 15 | 15 |
| Extra lexical errors replayed in four pairs each | 16 | 16 |
| Extra entry and identity outputs or errors replayed in four pairs each | 31 | 31 |
| One-byte short-write cases including extra outputs and errors | 569 | 567 |
| Permission failures overlapping successful changes | 44 | 44 |
| Names with successful output replays | 154 | 153 |
| Names with rejected stdout including paired checks | 159 | 158 |
| Distinct names with [boundary checks](boundary.py) | 310 | 309 |
| Names requiring integration suites for positive evidence | 61 | 61 |
| Installed names exercised | 310 | 309 |

At `adec5462`, all four installations passed the direct checks and
the guest workloads, including all 37 wave markers. The 54 installed
executables matched the independent MIR validation builds byte for
byte. Compared with `71516f3d`, only `rustbox-primitives` changed, adding
288 bytes on ARM64 and 480 on x86_64 per installation.
The [toolchain replay](../toolchain/README.md#production-qualification)
passed 561 cases per installation. The original archive retained 28
differences per installation. All 3,444 adjusted cases passed without
a script timeout.

The first adjusted compact x86_64 run at `4ef11e3f` reached the 20-second
deadline in `compression_aliases`. Repeating both x86_64 profiles with
the same binaries and deadline passed. All 3,444 adjusted checks passed
on the completed runs. Keep the initial timeout open.

At `7a071980`, the first full ARM64 archive run
reached the 20-second deadline in `linux_mktemp`. Repeating both ARM64
profiles with the same binaries and deadline restored 3,332 passes and
112 historical differences. All 3,444 adjusted checks passed. Keep the
original timeout open.

At `a0f71aa8`, the first adjusted ARM64
run recorded status 124 for `compression_aliases` in the full profile
at the original 20-second deadline. The ARM64 repeat with unchanged
binaries and deadline passed that script in both profiles. All 3,444
adjusted checks passed on the completed runs. Retain the first timeout
separately. The cause remains open.

During parallel validation
at `5dca0bb8`, compact x86_64 `linux_mktemp` reached the 20-second
deadline with status 124.
Repeating the unmodified x86_64 suite with the same binaries and
deadline passed that script in both profiles. The cause of the initial
timeout remains open. At `e8e747e9` the first raw run reached the same
deadline in `compression_aliases` on compact ARM64 and encountered a
[producer error](#branch-input) on compact x86_64. Repeating both raw
guest runs with the same binaries and deadlines restored the prior
3,332 passes and 112 differences. The compression timeout remains an
unexplained observation. At `f67781bd`, during concurrent
builds and proofs, compact x86_64 also reached the 20-second
deadline for `compression_aliases`. The isolated x86_64 replay passed
that script in both profiles with the same binaries and deadline.
The timeout remains a separate observation. The replay cannot establish
progress under arbitrary load.

At `2833544c`, the first x86_64 original run added one difference to the
prior 112. The compact `linux_mktemp` script hit its 20-second deadline.
The first adjusted run returned 124 for full `compression_aliases`, so the
review rejected the incomplete suite. Both observations remain open.
On sequential repeats with unchanged builds and deadlines, both scripts
passed in both profiles. The original comparison returned to 3,332
passes and 112 differences. All 3,444 adjusted cases passed. The first
runs overlapped other workloads. The logs cannot establish the cause
of either timeout.

At `dd30826c`, the first original run added two timeouts to the 112
existing differences. Full ARM64 `compression_aliases` and compact
x86_64 `linux_mktemp` returned 124. With the same binaries and limits
the replay had 3,332 passes and 112 differences. All 3,444 adjusted
cases passed. Three timed repeats of each script on each installation
recorded 1,452 child commands. The longest measured script and child
took 4.70 and 1.03 seconds respectively. These
observations leave the two 20-second timeouts unexplained. The installed
sweep passed its direct checks and all 37 workload markers per installation.
Only `rustbox-primitives` changed from `4f1c1a91`, adding 160 bytes on
ARM64 and 288 bytes on x86_64. All 54 binaries matched independent builds.

At `1ebb1e7a`, all 15,360 direct checks passed. Each installation
passed all 37 workload markers, `compression_aliases` and `linux_mktemp`.
The original archive matched the completed `dd30826c` replay case by
case, with 3,332 passes and 112 differences. All 3,444 adjusted cases
passed. All 54 binaries matched independent builds. Only
`rustbox-primitives` changed from `dd30826c`, growing by 304 bytes on
ARM64 and 416 bytes on x86_64.

At `f53011b3` the four installations passed all 15,360 direct checks
and all 37 workload markers per installation. Against `1ebb1e7a`, all
3,332 passes and 112 differences in the original archive were unchanged.
All 3,444 adjusted cases passed. The six executables using the
[shared map](#map-indices) changed. Their combined size fell by 720 bytes
on ARM64 and 960 on x86_64 in each profile. All 54 executable hashes
matched the independent builds.

At `08b655d6`, only `rustbox-primitives` changed from `4f783526`, growing by
720 bytes on ARM64 and 1,120 on x86_64 per profile. All 54 executables
matched the independent builds. The four installations passed 15,360
direct checks and all 37 workload markers per installation. The archive
retained all 3,332 passes and 112 differences. All 3,444 adjusted cases
passed. Each installation passed the [toolchain references](../toolchain/README.md#production-qualification)
and [patch replays](../toolchain/README.md#recursive-diff-and-unified-patch-sets).
All eight [Linux 6.12 boots](../toolchain/developer/README.md#rebuild-the-test-kernel)
passed with the new installations and previously built kernels, including
both disk and swap fixtures, 26 modules and seven stream checks per boot.
The namespace and module trace checks passed. Fresh toolchain rebuilds
remain open.

At `d6f32df8`, only `rustbox-primitives` changed from `08b655d6`. It grew
by 960 bytes on ARM64 and 1,376 on x86_64 in each profile. All 54
executables matched independent builds. The four installations passed
15,360 direct checks and all 37 workload markers per installation.
The first original archive run
had 3,331 passes, 112 known differences and a timeout in
`compression_aliases` on compact x86_64. Repeating the x86_64 archive
with the same 20-second script limit restored all 3,332 passes across
the four installations. The timeout remains unexplained. All 3,444
adjusted cases passed. All four installations passed the toolchain
references and patch replays. Eight disk and swap boots passed with
the previously built Linux 6.12 kernels and 26 modules, including
namespace and module trace checks. Fresh toolchain rebuilds remain open.

At `21ff8548`, the four installation sweeps passed 15,360 direct checks.
All 54 executables matched independent builds. The original archive
retained 3,332 passes and 112 known differences. All 3,444 adjusted
cases passed on the completed runs. The first adjusted runs returned
124 for full ARM64 `sleep` and compact x86_64 `test`. On the next
x86_64 run, the compact reference `gawk` exceeded five seconds. The
combined help and version cases for full `sfdisk` and compact `pinky`
exceeded three seconds. Each passed again with unchanged binaries and
deadlines. All five initial timeouts remain unexplained.

Intermediate builds had incomplete runs. On `93a4f639` the administration
proof checks passed on retry with the same 120-second limit. On
`50c87dea` the x86_64 terminal guest reached its 360-second deadline
twice. A third run completed all 2,008 checks. That build's adjusted
x86_64 archive reached the 550-second guest deadline after a timeout
in `compression_aliases`. None of these retries explains the earlier
timeouts.

At `972efe95` the x86_64 `users` guest reached 180 seconds after 1,486
checks. Both guests completed all 1,584 checks on repeat with the same
deadline and matching earlier results. The x86_64 boot proof mutation
also passed on retry at the same 120-second limit. That build's adjusted
x86_64 archive and both original archive guests at `fa8ab744` were
incomplete. Both `fa8ab744` logs include a `compression_aliases` timeout.
At `7f889c56`, all 3,444 adjusted cases passed and the original archive
retained its 112 differences. The causes of the timeouts remain open.

At `ed2301d8` the original archive had 113 differences. The extra
one was status 124 from `compression_aliases` on compact x86_64.
The unchanged x86_64 rerun restored the usual 112 differences across
the four installations. Three isolated runs on that compact installation
passed the same 20-second script deadline. Three instrumented runs with
a longer outer deadline completed all 46 child invocations each. All
3,444 adjusted checks passed. The first timeout remains unexplained.

Every installed name must have a separate boundary case. These cover missing
operands or files, malformed data, rejected actions and valid limits. Each
checks exit status, stdout, a diagnostic rule and the workspace snapshot.
The unbounded writer `yes` instead requires status 1 and a diagnostic when
stdout goes to `/dev/full`. Four extra cases cover a second `shred` failure and
short records for `who`, `users` and `uptime`. The `script` case requires the
transcript creation error with devpts mounted. A failure to open the terminal
would otherwise pass a generic rejection check. Most cases check only the
presence or absence of stderr. The snapshots exclude state outside the
temporary directory and cannot detect changes reversed before exit.

### Unsupported security labels

At `28a0e599`, 22 of 25 explicit label requests exited successfully and
changed the workspace on each installation. The affected names were
`cp`, `mv`, `install`, `ginstall`, `mkfifo` and `mknod`. The three
`mkdir` invocations already failed. All seven help texts advertised
unsupported behavior.

[The boundary checks](boundary.py) require exit 1, a diagnostic, empty
stdout and an unchanged snapshot for the 25 requests, including a mixed
`--preserve=mode,context` list. They repeat each diagnostic under output
pressure. Each command must also accept a literal `-Z` after `--` and
omit the unsupported switches from help. The [compiled checks](../release-mir/README.md#security-label-options)
cover the option tables and selected error exits. These tests do not
inspect security labels on a live SELinux or SMACK filesystem.

At `ff5c1dc2`, `ls`, `dir` and `vdir` accepted `-Z` and `--context` but
produced ordinary listings. `id` always refused these requests even though
its help advertised them. For each name check both options and an explicit
label argument. Require an unchanged snapshot, empty stdout, a diagnostic
and status 2 for the listings or 1 for `id`. Check all four help texts.

The previous 72 help footers pointed to GNU for Rustbox issues. They now
share the project issue URL. A separate guest run invoked `--help` on all
310 full and 309 compact names, then repeated with stdout on `/dev/full`.
Of those, 292 full and 291 compact commands wrote to stdout on the first
run. All those writers reported failure with a diagnostic on the second.
Some commands treat the argument as an operand. These observations add
no credit to the direct checks or to option semantics.

### Output checks

For repeatable output checks, first require the expected bytes or output
pattern. Replay the operation with two callers. After the reader resumes,
the delayed writer must still succeed and meet the same output expectation.
For a full or disconnected sink, require the exact failure status, empty
stdout and a diagnostic. The same name can have two cases.
This caught a silent status 3 from `getopt` and a false success from
`ldd` when the system loader lost its listing. The checks cover those
operations. Arbitrary failure offsets remain open.

The 65 filesystem rejection cases compare status, diagnostic presence, empty
stdout and before/after directory snapshots. Snapshots include inode, link
count, mode, owner, group, modification time, contents and symlink targets.
Other cases range from output patterns to byte comparisons and live kernel
effects. Integration labels identify the suite whose success is required.
A boundary check alone never qualifies a name.

The driver checks executable bytes against the builds, requires the same
direct cases on both targets and checks installed names and hashes again
at the end. It writes guest logs, [link proofs](../release-mir/README.md#link-and-unlink)
and `effects.csv` with one row per target, profile and name. A row identifies
the checks run. Untested options, inputs and schedules remain open.

## Per-applet review

Run `python3 tests/qualification/review.py "$out" "$models" "$stage" >review.csv`
with the installed sweep directory and the fresh output directory of
[check-proofs.py](../check-proofs.py) for the same revision. The report
tracks each installed spelling separately across both architectures.
Supply the same installed stage to recheck each name, executable and
SHA-256 against the CSV. Omitting it allows offline inspection of the
logs without rechecking the installed files. Both modes require consistent
hashes for aliases and the assigned integration suite for each name.
Install the `lz4` and `zstd` reference commands on the reviewing host.
The review replays the worker output against them and the Python
standard library even when reading the logs offline.
Run `python3 tests/qualification/review_cases.py "$out" "$models" "$stage"`
to check rejection of 1,153 incomplete or misattributed reports.
Both command columns give exit codes for a delayed reader and a failed
sink. The latter must agree across all five failed writes. A blank positive
output column means that the paired writer checks used only the boundary
workload (156 names per profile). Other checks still exercise successful
operations, including silent commands. The `pgrep` parent PID varies
between boots. Compare its numeric value within each run, then replace it
with `PARENT_PID` for cross-run comparisons. Input bytes and the workspace
come from [the cases](boundary.py). The reader checks the observations
against the corresponding passed cases on every applicable installation.
A partial result supports only the indicated behavior.

For each applet, review one advertised operation at a time. Record what
must change, what must survive failure, and when the command may block.
Resolve differing GNU results against the [Rustbox contract](../../GOAL.md#correctness-release-criteria).
A shared executable never gives one name credit for another.

| Applet | Correct outcome | Races | Faults | Deadlocks |
| --- | --- | --- | --- | --- |
| `link` | A fresh name identifies the source entry itself. Preserve existing targets. | Only one creator wins. A concurrent removal may free the slot. | Failed creation adds no link. | Under fair scheduling each modelled attempt reaches a result. |
| `unlink` | Remove only the named entry. Preserve other names and symlink referents. | Only one remover can take an entry before recreation. | Failed removal leaves the entry intact unless another caller changes it. | The same progress obligation applies even when removal fails. |

The mixed test runs 16 pairs per installation with both launch orders,
two initial states and all four combinations of directory write access.
It checks both statuses, diagnostics, entry identity, link counts and the
remaining workspace against either serial order. Each pair contributes
two applet results. The [model](../../proofs/EntryRace.tla) assumes an
atomic operation. Concurrent parent replacement and nonreturning kernel
calls remain open.

### Operation decisions

Run the [operation review](operations.py) with a fresh destination after
the installed command sweep. Use the same full proof and compact build
directories as the sweep. Run the [help and version replays](#help-and-version-replays)
against this installation first. Supply Lean, the full compiler outputs,
the checked copy-status prerequisite, and the source tree for those builds.

```sh
python3 tests/qualification/operations.py "$out" "$models" "$stage" "$proofs" "$compact" "$versions" "$help" "$decisions"
python3 tests/qualification/operation_cases.py "$decisions"
```

The second command checks the accounting, removes a family member, drops
each compiled Boolean operation in turn, changes the terminal and direct
help advertisements and suppresses each referenced proof on each architecture.
The `ed2301d8` review checked 730 distinct references and rejected 1,553 incomplete reviews.
Every removal must prevent publication.

Each reference includes the proof module and theorem. At `58db1b93`,
removing `components.ordered` still allowed the path decisions because
`durationpath.ordered` was present. Removing `optionsteps.options` was
also masked by `syncpath.options`. Both errors reproduced on both
architectures. The corrected reader rejected each removal with the
unrelated proof left intact. On the previous 288 references, the 583
controls passed and the 772 rows retained their original decisions.
The controls include both exponent proofs and all 15 login path
proofs on each architecture. Terminal commands
add seven more projections and the normal return theorem on both targets.

* `review.csv` lists the observed command checks. The [family assignments](families.tsv)
  partition the 310 installed names by function. Each spelling must occur
  exactly once. The 11 multicall entry names have their own obligations.
* `advertisements.json` records the status, stdout and stderr of a direct
  `--help` in a fresh directory. Require agreement at all installed locations,
  normalizing only the profile directory in the invocation path printed by
  `m4`. This captures shared usage, rejections and silent calls. It cannot
  enumerate every option, combination or operation performed by a dispatcher.
* `operations.csv` separates the four decisions with their required Lean
  claims and a scope section below. The driver rechecks the installed bytes,
  compiler inputs and relevant projections on each architecture. A decision
  also requires the guest observations for that spelling. An open inventory
  has no operation-level claim, even when the name sweep passes.
* `families.csv` counts passes only when all four dimensions pass. It counts
  partial reviews separately. A failed prerequisite aborts publication of
  the decisions. An incomplete inventory leaves the denominator, untested
  count and failure count unknown. No unknown is treated as zero.

The `ed2301d8` executables with review code `2f8e41d0` passed 1,126
contracts across 106 names. After the [terminal EOF](#terminal-eof)
rerun, the 30 complete scoped inventories include `rev`, `uuidparse`
and `column`. The [archive timeout](#linux-fixture-profile) remains open.
The two Boolean commands account for six and the two lexical path
commands account for 17. The entry and identity table covers
41, [file synchronization](#file-synchronization) covers eight,
[repeated output](#repeated-output) covers 28,
[directory and terminal observations](#directory-and-terminal-observations)
cover 76, [environment output](#environment-output) covers 40,
[processor counts](#processor-counts) cover 40 and
[echo output](#echo-output) covers 52. The [terminal commands](#terminal-commands)
cover eight `clear`, six `reset` and 128 `stty` contracts.
The [init contracts](#help-and-version-replays) cover help and version
on eight routes and eight additional invocations of `rust-init`. Another
140 cover [direct help and version output](#help-and-version-replays)
for 70 names. [Concatenation](#concatenation) adds 62 beyond those two.
[Stream checksums](#stream-checksums) add 38 beyond the two direct requests for `sum`.
[Random identifiers](#random-identifiers) cover ten contracts.
[Graph ordering](#graph-ordering) adds 30 beyond the two direct requests for `tsort`.
[Record reversal](#record-reversal) adds 26 on two routes.
[Host identifiers](#host-identifier) add 18 beyond the two direct information requests.
[Login lookup](#audit-uid-lookup) adds 22 and [session listings](#session-listings)
add 52 beyond their direct information requests, including 30 for `who`.
[Native session dumps](#native-session-dump) add ten beyond the direct
information requests. [Uptime options](#uptime) add 14 beyond direct help and version.
[Sleep waits](#sleep-waits) add four contracts for normalized durations.
[Hostname](#hostname) adds 22 contracts beyond direct help and version.
[Configuration queries](#configuration-queries) add 110 beyond those two requests for `getconf`.
[UUID parsing](#uuid-parsing) adds 30 and [UUID generation](#uuid-generation)
adds 24 beyond direct help and version. [Column layout](#column-layout)
adds 40. Five multicall names
account for 30 processor, 39 echo,
four clear, three reset, 96 stty, 30 directory, 27 terminal observation, 30 environment,
21 repeated output, 48 concatenation, 30 checksum, 24 graph ordering,
13 record reversal, 15 host identifier, 18 login lookup, 42 session listing,
six native session dump, 12 uptime option, three sleep wait,
18 hostname, 84 configuration query, five random identifier, 16 UUID parsing,
13 UUID generation and 20 column layout contracts.
Other operations of those dispatchers remain open.

The 651 partial rows include eight [UUID generation](#uuid-generation) reviews, 11 [map index checks](#map-indices),
32 [resolver input checks](#resolver-inputs),
32 [stream length checks](#stream-checksums),
12 [terminal operations](#terminal-commands),
four [staged outputs](#staged-outputs)
for `cp`, `mv`, `install` and `ginstall`, two [symlink transfers](#symlink-metadata)
for `cp` and `mv`, five [move operations](#move-identity),
[branch input](#branch-input) in `sed`, 81 [decoding operations](#compression-decoding),
48 [parallel encodes](#compression-workers),
88 [encoding operations](#encoding-pipes), 21 routes for
[hexadecimal fractions](#hexadecimal-fractions), 25 for [decimal fields](#decimal-fields),
124 for [session listings](#session-listings), 52 for [implicit time inputs](#implicit-time-inputs)
and 52 for [implicit account inputs](#implicit-account-inputs). Four routes
each cover [timeout delivery](#timeout-signal-delivery), [named lock targets](#named-lock-targets),
[lock timing](#lock-timing) and [named command lifetime](#named-command-lifetime).
Another 13 cover [captured output](#captured-command-output), 20 cover
[launch errors](#launch-error-reporting) and four cover [empty-input xargs](#xargs-empty-input).
The [uptime review](#uptime) accepts race checks on 12 partial rows
covering local time input, live counts and named archives through four
routes. The four named command lifetime rows also pass their race check.
The other 635 partial rows have all four dimensions open.
Across all reviewed operations, 1,142 pass the race check and 1,126 each
pass correctness, fault handling and deadlock checks.

Of the 280 incomplete inventories in 31 families, 82 have partial rows and 142 have
no reviewed operations. The remaining 56 names have passing rows and open
inventories. The session count contracts exclude terminal filtering.
Historical fixture results remain separate.

### Terminal commands

The [guest driver](terminal_cli.py) runs `--terminal-operations` for
`clear` and `reset` directly and via `rustbox-primitives`. The
[reader](terminal_cases.py) checks 107 results per `clear` route and
93 per `reset` route, plus 151 per `stty` route. All 4,016 checks passed
at `71516f3d` with matching installed digests. The expanded suite runs
both profiles in each guest. The original 180-second guest limit stopped
two runs during the compact section. Both architectures finished within
360 seconds with the same individual command and blocked-writer deadlines.
Require the exact shared help line
`clear [-x] | reset` followed by LF. The review rejects any change to
that advertisement until the contracts are revisited.

**Correctness.** With no arguments `clear` emits ESC [ H, ESC [ 2 J and
ESC [ 3 J in order without spaces or newline. These requests move the
cursor home, clear the screen and erase saved lines. A single `-x`
omits the third request. A single `--help` emits the usage line. These
paths must return zero with no diagnostic on successful output. Reject
every other argument list, including `--version`, repeated flags and
help with an operand. Require status 1, empty stdout and
`unsupported terminal option` followed by LF on usable stderr.
Check the exact bytes on pipes and raw pseudoterminals. Require an
unchanged workspace and unchanged input terminal settings. The contract
ends at the output bytes. A display's interpretation is external.

**Races.** While one caller is observed waiting in a write to a full
pipe, run another with different arguments and separate output to
completion. Check both results. Also stop two writers on one full
pipe before draining it. Accept either order of the two intact replies.
For this shared pipe assume Linux atomic writes up to 4,096 bytes and
enough capacity after the drain. Other shared sinks, concurrent terminal
reconfiguration and changes to process memory are outside the scope.

**Faults.** For every successful output and the invalid argument
diagnostic, impose every file size limit from zero through one byte
short. Require exactly the accepted prefix, status 1 and the write
diagnostic on usable stderr after a failed stdout write. A failed
diagnostic leaves status 1. Exercise full sinks, both outputs full,
nonblocking backpressure and reader disconnect with SIGPIPE ignored
or at its default disposition. The latter terminates by signal. The
[compiled paths](../release-mir/README.md#terminal-commands) also
check that failed stream setup prevents clearing.

**Deadlocks.** Leave the input pipe open without data. The `clear`
handler has no input read, lock or peer dependency. Assume successful
launch and allocation, finite Linux argument vectors, returning setup
calls, finite interruptions, fair scheduling and output and diagnostic
streams that accept data or report failure. The projected handler is
acyclic. The output proofs bound serviced writes and account for short
prefixes. The scheduled tests drain or close the pipe only after the
independent peer exits.

**Reset and standalone stty sane.** Accept `reset` with no arguments
or a single `--help`. Help and rejection use the same byte and failure
rules as `clear`. Reject `reset -x`. On nonterminal input emit ESC c
without reading. On a terminal, apply `stty sane` before emitting ESC c.
Standalone `stty sane` produces no stdout and fails on nonterminal input.
Check it directly, via `rustbox-env`, via `rustbox-primitives` and through
both. Require the advertised expansion in the installed help.

* **Correctness.** Compare all 36 TCGETS bytes on Linux pseudoterminals
  against an independent calculation from the advertised flags. Start
  with opposite input, output and local flags and nondefault control
  bytes. Check the normalized input speed, unrelated bits, line
  discipline, 17 control characters and two unused bytes.
* **Races.** Require stable descriptors and exclusive configuration
  access from the input probe or first read through the update and
  readback. Linux exposes separate calls, so a competing read-modify-write
  inside that interval can lose a change. Once procfs shows the caller
  blocked writing a reply or diagnostic, run a peer on the same terminal.
  Require its exact settings before and after draining or disconnecting
  the first caller. These 64 schedules check both exit status and bytes.
* **Faults.** Inject EIO on TIOCGWINSZ for `reset` and on TCGETS and
  TCSETSW for both commands. Require status 1, the diagnostic, no control
  sequence and unchanged settings. All eight probe refusals instead
  produced ESC c and status 0 at `c4c4f964`. Separately lock ECHO off
  with TIOCSLCKTRMIOS in the privileged guest. Linux accepts the other
  changes. Require the exact partial state and an invalid argument
  diagnostic on mismatch. Neither failure nor a later failed write
  rolls back changes already made.
* **Deadlocks.** Assume fair scheduling, finite interruptions and
  service or failure of each device request, including the TCSETSW
  drain and any job-control stops. The [compiled paths](../release-mir/README.md#terminal-commands)
  have one setting, 15 character rows and 72 mode rows. They issue at
  most one update and one readback. The reply or diagnostic does not
  reenter the settings loop. The stalled writer tests require the peer
  to complete before the sink is serviced. A permanently stopped
  terminal or unserviced sink has no completion guarantee.

**Other standalone settings and queries.** Use the same Linux
pseudoterminals, four invocation paths, stable descriptors, exclusive
configuration interval and service assumptions. The 32 scoped operations
per route include `sane`, the other named combinations in the installed
help (including negative spellings, `LCASE` and `parity` aliases), `tabs`,
`-tabs`, `size` and `speed`. For speed use the standard Linux baud codes,
excluding arbitrary numeric rates via BOTHER.

* **Correctness.** Compare all flags and characters, window dimensions
  and pixel fields. `dec` resets only interrupt, erase and kill among
  the control characters. `cooked` and `-raw` restore EOF and EOL.
  `raw` and `-cooked` clear the advertised input flags and retain IUTF8.
  `decctlq` disables IXANY and `-decctlq` enables it. Check the literal
  expansion of every named combination in help. `size` prints rows then
  columns. `speed` prints a common rate once or differing input and
  output rates in that order. Both leave the terminal unchanged.
* **Races.** For each additional setting block a refused update in its
  diagnostic. For each query block normal output. Run a successful
  `stty sane` on the same terminal and require its exact changes before
  and after draining or disconnecting the first writer. The 992 extra
  schedules cover both outcomes. The query result describes the earlier
  observation. There is no snapshot across multiple system calls.
* **Faults.** Inject TCGETS and TCSETSW errors. A rejected update leaves
  the prior state intact. Linux PTYs force CS8 and clear PARENB even on
  a successful ioctl. For parity requests that cannot be satisfied,
  require status 1, the mismatch diagnostic and every retained change.
  Check window-read errors, full sinks and disconnected readers for the
  query paths.
* **Deadlocks.** Each validated setting takes a finite table scan and
  a straight-line edit sequence, followed by at most one update and
  readback. Queries issue no update and send one buffered reply.
  A peer must finish before the first sink is serviced. The same drain,
  interruption and scheduler assumptions apply as for `sane`.

**Full display and mixed settings remain open.** At `d73ebe81`, each
route failed ten cases per installation. Five single settings and one
ordered batch changed the wrong fields. Repeated `size` queries reported
stale dimensions. An injected window-read EIO lost the diagnostic in
a mixed query and produced success with incomplete output for both
`-a` and `--all`. All 160 failures were absent at `71516f3d`.

Require the advertised expansions even where a compatibility mode
would change more state. Within a batch, a query reflects earlier
settings in argument order, including zero rows and 65,535 columns.
Check the exact display for both spellings. A window-read failure
must stop before applying pending changes or emitting buffered output.
A refused resize prevents the mode change. A refused mode change
preserves an applied resize. Failed delivery leaves both changes
visible. Arbitrary combinations, other option paths, explicit device
selection and competing updates inside the configuration interval
remain outside the scoped decisions.

### Concatenation

Run [the cat suite](cat_cli.py) with `--cat-operations` in the disposable
guest. The [reader](primitive_cases.py) requires 1,349 cases per installation.
All 5,396 passed at `4f1c1a91`. Test direct `cat`, `rustbox-text cat`,
`rustbox-primitives cat` and `rustbox-primitives rustbox-text cat`.

Split the input between CR and LF. Compute the expected result by
splitting the concatenated bytes on LF, including empty lines, all
256 byte values and a final CR. Check every subset of the ten short
flags directly. On each dispatcher route test the 48 combinations of
three numbering policies and four independent switches. Include all
seven long names, unique and ambiguous prefixes, conflicting flags in
both orders, repeated stdin, `--`, rejected arguments and early help and
version. Check the SHA-256 of all lines numbered 1 through 1,000,001
against six-column decimal numbers followed by tab and LF.

Test missing and invalid inputs, a hard link to stdout, two failed
reads and a nonblocking read error after a pending CR. Check the status,
exact bytes on both streams and workspace. On an input error, report
the operand, keep earlier bytes, continue with the next file and retain
failure status. On output or diagnostic failure, stop. Check accepted
one-byte prefixes. For plain bytes, visible bytes and a final pending
CR, check a peer during full, disconnected and nonblocking output.

Block the first write after pinning both files, replace the second file
and require an independent process to read the replacement. On drain,
the original reader must finish with the earlier file. On disconnect,
require the broken pipe diagnostic and failure. Neither case permits
the reader to change the replacement.

The [compiled reader](../release-mir/cat_path.py) checks the parser
tables, all 512 encoder inputs, file selection, device and inode
comparisons, line decisions and failure exits. The
[25 theorems](../release-mir/CatPath.lean.in) cover finite chunks,
continuation after input errors, stopping on output errors and pending
CR across buffers. For any valid decimal prefix, each carry moves one
digit left. The three vector accesses stay in bounds and an exhausted
prefix gains one leading digit. Induction checks the value, digit range,
growth and padding. Each architecture rejects 38 changed decisions,
including the old overflow marker and all three off-by-one indices.
Assume finite operands and data, successful allocation, faithful pinned
opens, stable data on each opened inode, independent streams, returning
reads and writes with only finitely many interruptions, fair scheduling
and the standard slice and iterator contracts. A pin fixes one lookup.
There is no atomic snapshot across paths. Inputs and sinks sharing a
pipe or waiting forever for external service remain outside this model.

At `305df7fc` the number after 18 nines was `>00000000000000000`.
The [decimal_carries test](../../applets/primitives/src/cat.rs) seeds
all nines and checks two successive numbers against independent
`u128` formatting. With the old buffer seeded through 18 digits the
test failed on the carry. At `4f1c1a91` it passes through 38 digits.

In separate test builds, initialize only the counter to 18 nines. On
each route, concatenate files containing `x` and `y` each followed by LF.
Check `-n`, `-b`, `-A -s -nb`, `--number` and `--number-nonblank`.
Require decimal 10^18 and 10^18 + 1 followed by tabs, the input lines
and the requested end markers. All 80 wrong results on the old build
were corrected. The normal calls returned zero with empty diagnostics.
All 80 writes to a full sink returned 1 with errno 28 on both revisions.
Inputs remained unchanged. The unmodified installations exercise the
million-line case separately. The 64 scoped contracts include the two
direct information requests counted above.

### Record reversal

The 13 contracts apply both to `rev` and to `rustbox-primitives rev`.
Run `--rev-operations` in the [guest](rev_cli.py). The
[reader](primitive_cases.py) requires 52 cases per route and installation.
All 416 passed twice at `f53011b3` with identical logs.

* **Correctness.** Use the first nonempty value of `LC_ALL`, `LC_CTYPE`
  and `LANG`. A case-insensitive `utf-8` or `utf8` substring selects
  Unicode scalars. Otherwise reverse bytes. Each undecodable byte
  forms its own unit. Compare against Python with `surrogateescape`
  for every scalar, every adjacent byte pair, truncations, a combining
  mark and each split inside a four-byte character at a 64 KiB boundary.
  Check LF and NUL, empty and unterminated records, option precedence,
  abbreviations, repeated flags and `--`. Each operand starts a new record.
* **Races.** Replace the second file while the first write is blocked.
  The original process must read the pinned file and a peer must see
  the replacement. Check workspace contents, file identity and rejection
  of an output alias through a hard link.
* **Faults.** A missing first file stops output. A missing later file
  preserves earlier output and stops before the next file. Reject
  directories. A read error discards the pending record. A write error
  can leave an accepted prefix. Check status, diagnostics, full and
  nonblocking sinks, disconnection and one-byte writes.
* **Deadlocks.** Require a complete record before EOF and withhold a
  partial record until completion. Drain or disconnect independent
  streams in either order. Each refill or chunk reduces twice the
  unread length plus the buffered length. Each scan consumes at least
  one byte of the record.

The [implementation and model checks](../release-mir/README.md#utf-8-cell-widths-and-record-reversal)
assume a fixed process environment, Linux descriptor semantics, stable
opened contents, independent streams and sufficient memory for representable
buffers. Input is finite, the first EOF ends that operand, scheduling is
fair, interruptions are finite and I/O eventually returns or fails.

### Terminal EOF

A zero-byte read ends one record reader. A terminal stays usable after
EOF. If a read returns zero after a fragment, return that fragment once
without adding a delimiter. Every later call on that reader must return
no record without touching the descriptor. A separately opened operand
can still consume a later request.

Run `--record-eof` in the [guest](records_cli.py). Queue a fragment,
a canonical terminal EOF and a distinct next line before launching
the applet. Require the exact output, exit status, diagnostic and file
state. Read back the untouched next line from the terminal after exit.
The serial `paste -s - -` control gives that line to a new reader.
Parallel `paste` shares the reader for repeated standard input and keeps
exhausted columns empty while another column supplies rows. Further
EOF markers let the broken reader exit. A timeout cannot pass this test.

The [reader](primitive_cases.py) requires 114 results per installation
including each dispatcher route. These cover `paste`, `uniq`, `sort`
(including merge), `shuf`, `fmt`, `cut`, `comm`, `join`, `numfmt`, `nl`,
`csplit`, `dircolors`, `rev`, `column`, `xxd`, `uuidparse` and checksum file
input for `cksum`, `b2sum`, `md5sum`, `sha1sum`, `sha224sum`, `sha256sum`,
`sha384sum` and `sha512sum`. The account reader in [logname](#audit-uid-lookup)
requires a regular file. All 1,008 of its cases passed separately.

Each of `85a9252b`, `7b140ddd`, `82546768` and `1ff601f7` failed 448
cases and passed eight complete-line controls. Both runs at `ed2301d8`
matched on all 456 cases. This checks one shared input boundary.
Other operations remain subject to their own reviews.

### Bare option defaults

Each occurrence of a grouping method or sort check mode contributes a
value in argument order. Only an omitted value selects a default. An
explicit empty value is invalid, as is a bad earlier method followed
by a good one.

* In `uniq`, bare `--group` selects `separate` and bare
  `--all-repeated` or `-D` selects `none`. Repeating a flag resets a
  previous method. A short bundle still processes later flags.
* In `sort`, `-c` or bare `--check` selects `diagnose-first`.
  `-C`, `--check=quiet` and `--check=silent` suppress the disorder
  diagnostic. Both modes return 1 for disorder. Rustbox uses the last
  valid setting consistently with its ordered options. GNU sort rejects
  mixed quiet and diagnostic requests. The independent expectations use
  the final request and check stderr separately from status.

Run `--bare-defaults` in the [guest](optional_cli.py). Each installation
exercises all four routes for both commands. The other direct callers
of the optional argument parser are `od`, `pr`, `lscpu` and `prlimit`.
Check both long and short forms for each, including output formatting,
mutually exclusive CPU lists and duplicate limit rejection. All cases
check status, output, diagnostics and unchanged workspace state.
The [parser checks](../release-mir/README.md#bare-option-defaults) cover
individual decisions. The [adjacent record checks](#adjacent-records)
cover the rest of `uniq`. See [order checks](#order-checks) for `sort`.

### Shared diagnostics

A shared error must identify the operation that failed. In the four
`2bd979d7` installations, a missing output directory in `split` and a
missing scratch directory in `sort` produced 32 references to archives.
An injected mode change failure in `uniq`, `curl`, `wget` and `e2label`
named `sort` in 56 more cases. Another 16 cases called `sort` itself.
The common helpers now report `pin directory` and `set output mode`.
An archive-specific open retains its own diagnostic.

Run `--stream-locks`, `--sort-operations` and `--uniq-operations`.
The [pipeline tests](pipeline.py) use loopback HTTP responses and a
single-group ext superblock in a private regular file. Require the
operation and Linux error number, the command's failure status, no
stdout and the original inode, links, mode, ownership, modification time
and contents. No temporary entry may survive. These cases exercise the
shared errors. General download and image operations remain open.

### Output directory contention

A named output in `uniq` or `sort -o` requires an exclusive lock on
the parent directory. A busy directory causes an immediate error even
for different filenames. Retry after the holder exits. Waiting could
deadlock an ordinary pipeline such as
`uniq source first | sort -o last -` when the downstream reader locks
the directory first. The upstream command owns a pipe writer until it
exits even when it writes its data to a file.

Run `--stream-locks` in the [guest](pipeline.py) on both profiles and
architectures. Check both commands in both positions directly, via
`rustbox-text`, via `rustbox-primitives` and via both dispatchers.

* **Correctness.** Require the busy-directory diagnostic, exit 1 for
  `uniq` or 2 for `sort`, and exact filtered bytes on a subsequent retry.
  The reader sees empty input and commits an empty output successfully.
  Check each exit separately. The last status alone can hide failure.
* **Races.** Wait until the reader holds the directory lock and is in
  a read on fd 0. Hand the only remaining pipe writer to the peer.
  The peer must acquire the exclusive lock or fail before staging.
* **Faults.** On refusal preserve the source and upstream destination,
  including inode, data, mode, owner and modification time. Require no
  temporary entry. Recheck the reader's output after retry.
* **Deadlocks.** Detect a blocking exclusive `flock` while the reader
  awaits input, then terminate that writer to release the reader. With
  nonblocking acquisition only interrupted calls retry. Assume Linux
  advisory locking by cooperating commands, stable paths, fair scheduling,
  finite interruptions and eventual service of diagnostics and storage.

These eight contracts cover contention before staging. See the [compiled checks](../release-mir/README.md#output-directory-contention).

### Sort byte order

For normalized whole-record byte keys, [the guest](sort_cli.py) tests
every combination of `-bdfir` with ordinary, stable and unique ties on
all four routes. Include every byte across LF and NUL fixtures, leading
blanks, actual zero bytes, and differences around the eight-byte cutoff.
On the four `9b5f45b4` installations both runs matched all 2,352
`sort` checks, including 1,536 byte-order cases.

* **Correctness.** Strip leading spaces and tabs before filtering.
  Dictionary order keeps ASCII letters, digits, spaces and tabs, even
  with `-i`. On its own `-i` keeps bytes 32 through 126. Fold ASCII case
  after filtering. Compare independent Python keys, reversing both key
  and raw fallback for `-r`. Preserve input order for stable ties and
  retain the first record for unique ties. Exercise both through spills.
* **Races.** Require immutable input slices, an unchanged order and
  each cached prefix paired with the record from which it was derived.
  There is no shared mutable state in the comparison.
* **Faults.** Prefixes fit in 64 bits. Distinct records can have the
  same prefix even before eight bytes due to zero padding. Recompare
  the full key on every collision. The [scratch checks](#sort-scratch-files)
  cover failures obtaining records and writing grouped runs.
* **Deadlocks.** The comparison operates on finite slices without
  blocking calls. Rejected bytes consume input without consuming a
  prefix slot. Kept bytes advance the index until eight have been stored.

The [compiled checks](../release-mir/README.md#sort-byte-order) cover
filter selection, the prefix shortcut and ties. Field keys, numeric and
version modes, the merge tree and the full inventory remain open.

### Sort scratch files

The [guest](sort_cli.py) adds 13 checks per route to the order and stdin
suites. Both runs on the four `2bd979d7` installations matched all 816
cases. The three contracts per route cover reads within a run, recording
a completed run and grouping runs for the next pass.

* **Correctness.** A 500-byte row and its 24-byte index exhaust the
  minimum 512-byte budget. Compare 1,057 runs against a stable sort by
  the first two bytes. Intermediate passes produce 34 then two runs.
  Also check the earliest representative under `-u`, reversed NUL
  records, a final unterminated row and merges of 32, 33 and 65 files.
* **Races.** Hold two inputs open after each sort has spilled. Inspect
  both processes through procfs. Each must own two distinct unlinked
  files and share neither with its peer. Check both outputs after EOF.
* **Faults.** A missing `-T` directory matters only if a spill is needed.
  Inject EIO on scratch reads and writes. Require status 2, the expected
  diagnostic, no stdout for these fixtures and an unchanged workspace,
  including the prior named destination. The missing directory diagnostic
  on this build incorrectly mentions an archive. See [shared diagnostics](#shared-diagnostics).
* **Deadlocks.** Each positive read reduces the remaining range. A zero
  read inside a nonempty request is an error. After each intermediate
  pass, the number of runs decreases. Assume finite inputs, sufficient
  memory, representable offsets, stable files, private anonymous inodes,
  fair scheduling, finite interruptions and eventual I/O service or failure.

The [compiled checks](../release-mir/README.md#sort-scratch-files)
assume correct sorting and merging within each group. The comparator,
winner selection, temporary filesystem fallback and full command remain open.

### Order checks

Run `--sort-operations` in the [guest](sort_cli.py). In addition to
[merge stdin](#merge-stdin-ownership), each installation runs 24 order
checks per route. The five contracts per route cover mode precedence,
input selection, first disorder, quiet checks and strict order. They
assume an order supplied by a consistent comparator. Key construction,
other sorting modes and the full inventory remain open.

* **Correctness.** Require status 0 for no violation, including an empty
  input and a single record. The first decreasing pair gives status 1.
  Under `-u` equality also fails. Check stderr independently in quiet
  and diagnostic modes. Test a later decrease, reverse order, NUL
  records, numeric and version order, stable ties and equal numeric keys.
  Reject merge, output and extra operands before reading input.
* **Races.** Hold a write lease until the checker reopens a pinned
  input. Replace the name with a disordered file. Require the original
  reader to report success and a peer opening the new name to report
  disorder. Assume stable contents of each inode and exclusive access
  to the input offset.
* **Faults.** Expect status 2 on missing input, an injected read error,
  a nonblocking refill with a live writer or failure of the disorder
  diagnostic. Exercise full, blocked, nonblocking and disconnected
  diagnostic destinations. Check the input position and filesystem
  for merge cases and compare the workspace after each order check.
* **Deadlocks.** Supply a disordered pair while keeping the writer
  open. Both records suffice for the checker to exit. Require a new
  read only while the observed prefix remains ordered. Assume enough
  memory for arguments and two records, a finite input, fair scheduling,
  finite interruptions and eventual service or failure of requested I/O.

Both runs on the `2bd979d7` binaries matched all 608 cases including the merge inputs.
See the [compiled checks](../release-mir/README.md#order-checks).

### Merge stdin ownership

In `sort -m`, all dash operands refer to one byte stream. Keep the
first occurrence in its original position and preserve every named
operand, including repeated names. Separate buffered readers can split
a long record or consume a second terminal request after EOF. A local
GNU sort 9.12 run with two dashes also split a 1 MiB record. Use the
input bytes and the prescribed merge order as the reference.

Run `--sort-operations` in the [guest](sort_cli.py). The four routes
each have 14 cases per installation.

* **Correctness.** Require complete records at 64 KiB and 1 MiB,
  including a final fragment. Check LF and NUL, mixed operands, stable
  ties, repeated names, 32 and 34 operands, ordinary sort and the
  single-input rule for check mode.
* **Races.** Only one reader may advance stdin. This assumes exclusive
  access to its file position, stable input and distinct named streams.
  The output descriptor check still applies after removing extra dashes.
* **Faults.** Inject a failed read and an aliased regular output. Require
  status 2, the expected diagnostic, no output and unchanged input
  position and workspace. Check both input and output on success.
* **Deadlocks.** Queue two terminal requests separated by EOF. Require
  completion with the second request still available to the next caller.
  Assume sorted finite merge inputs, sufficient memory and scratch
  space, fair scheduling and eventual service or failure of external I/O.

See the [compiled checks](../release-mir/README.md#merge-stdin-ownership).
The full sort inventory remains open.

### Merge output identity

For `sort -m` to stdout, reject a regular input with the same device
and inode as stdout. This rule applies across the direct merge limit
of 32 inputs. Larger merges stage the records first and could safely
append once, but changing the number of files should not change the
output identity rule. Ordinary sorting reads to EOF before writing.
A named `-o` target uses a separate file and permits in-place merging.

The [pipeline guest](pipeline.py) checks eight additional cases per
route and installation. The four contracts cover output identity only.

* **Correctness.** Check status 2 and the exact identity error for
  redirected stdin, a hard link, a later operand, NUL records and 33
  inputs. Check the bytes and inode for an ordinary append, a named
  in-place merge and a distinct output.
* **Races.** Compare live descriptors after opening the pinned input.
  Assume stable descriptors, regular file identity from Linux and
  cooperative storage without concurrent changes to the file contents.
* **Faults.** Propagate open and identity errors. Reject the matching
  file before reading it. Require an unchanged stdin position and
  workspace after refusal.
* **Deadlocks.** Two 32 KiB records fill one input buffer. A direct
  merge can append both before its next refill. Require refusal before
  writing. The guest limits file growth to three times the initial
  size. Progress assumes finite input, fair scheduling and eventual
  service or failure of opens, reads, writes and diagnostics.

See the [compiled checks](../release-mir/README.md#merge-output-identity).
Other sort operations remain open.

### Adjacent records

Run `--uniq-operations` in the [guest](uniq_cli.py). Each installation
runs 104 cases per route, directly, via `rustbox-text`, via
`rustbox-primitives` and via both. Each route has 23 contracts here
and one for [directory contention](#output-directory-contention).
The [reader](primitive_cases.py) also requires the [bare option](#bare-option-defaults)
and [terminal EOF](#terminal-eof) cases.

* **Correctness.** Split at LF or, with `-z`, NUL. Terminate the final
  fragment on output. Compare adjacent keys after skipping fields,
  skipping bytes and limiting width, in that order. A field includes
  its leading spaces, tabs and LFs. Counts are unsigned decimal and
  saturate at the 64-bit maximum. Fold ASCII letters only under `-i`.
  Preserve original bytes. The guest groups a list of records independently
  and checks every combination of count, repeated and unique selection
  with both separators. Default output takes the first member. `-c`
  prefixes the count right-aligned to at least seven columns and a space.
  `-d` selects runs of length at least two, `-u` singletons and `-du`
  nothing. `-D` emits all members of repeated runs. The combined `-Du`
  emits each member with an equal successor, so it omits the last.
  Check differing bytes within an equal run. `--group` includes singletons.
  Check all separator methods, invalid combinations, repeats, abbreviations,
  help, version and operand errors.
* **Races.** Replace an input after pinning. The first reader sees the
  original and a later reader sees the replacement. Reject a regular
  input aliased to stdout. Named output uses a private file and a single
  rename. In-place output reads the pinned inode. Require a trusted
  stable output directory, cooperating writers and no edits to a pinned
  inode. Input pinning can precede the lock, so concurrent transformations
  do not promise a read of the last writer's result.
* **Faults.** Check status 1, diagnostics and the exact written prefix
  on read and write errors, including failure of the delimiter alone.
  Reject multiply linked destinations. Compare the original tree after
  read, write, chmod, close and rename failures. Check new permissions
  under a controlled umask and preserved access bits on replacement.
  Assume working cleanup and ordinary local rename semantics. Crash
  durability and recovery after an unlink failure are outside this scope.
* **Deadlocks.** Observe repeated output before closing stdin. Each
  iteration reads another record, returns an error or ends the stream.
  A different buffered record becomes the first member of the next run.
  Use finite inputs with fewer than 2^64 records, enough memory for
  arguments and two records, fair scheduling, finite interruptions and
  eventual service or failure of file, pipe and diagnostic requests.
  Named FIFO peers must supply the requested open and I/O.

Both runs on `6cd3b005` matched all 1,664 cases. See the
[compiled checks](../release-mir/README.md#adjacent-records).

### Comparing records

Run `--comm-operations` in the [guest](comm_cli.py). The [reader](primitive_cases.py)
requires 84 cases per route and installation. The 18 contracts apply to
`comm`, `rustbox-text comm`, `rustbox-primitives comm` and
`rustbox-primitives rustbox-text comm`. Direct help and version also
appear in the information checks.

* **Correctness.** Compare sorted records by unsigned byte order. Accept
  a final fragment. For each distinct key an independent frequency table
  predicts the common copies first, followed by the excess in one file.
  Check all eight column masks with LF and NUL input, with and without
  totals. Only visible preceding columns contribute separators. The
  default is tab and an empty option value selects NUL. Totals include
  hidden rows. Check repeated flags, abbreviations and `--`.
  The last order option wins. Strict mode stops at the first decrease.
  Default mode checks a refill once an unpaired row has occurred, warns
  once per side and returns failure after output. Unchecked mode skips
  diagnostics. Identical descending inputs distinguish default and strict.
* **Races.** Both named inputs are pinned before the merge. Replace
  the second file while a lease blocks reopening it. Require the original bytes
  for that invocation and replacement bytes for a peer. Two `-` operands
  share one reader. Prime left then right and refill in that order when
  equal. Two names for the same regular file have independent cursors.
* **Faults.** Reject conflicting separators before touching either input.
  Check missing operands, directories, aliases of regular stdout, injected
  read errors, failed diagnostics, full and nonblocking sinks, disconnects
  and the exact one-byte prefix on data and total write failures.
* **Deadlocks.** A nonblocking FIFO writer detects and releases any
  unexpected reader on invalid arguments. Observe a complete row before
  EOF and service two concurrent writers in either order. Each merge
  step consumes one or two buffered records, even when all columns are
  hidden. The prefix and summary loops each visit at most three counters.

Assume finite inputs with at most `2^64 - 1` records per source, stable
contents on pinned files, enough memory for the current records, fair
scheduling and independently serviced reads, writes and FIFO opens.
The [compiled checks](../release-mir/README.md#comparing-records)
cover the merge decisions and progress argument.

### Pasting records

The 16 contracts apply to `paste`, `rustbox-text paste`,
`rustbox-primitives paste` and `rustbox-primitives rustbox-text paste`.
The direct information requests already appear in the help and version
checks. Run `--paste-operations` in the [guest](paste_cli.py). The
[reader](primitive_cases.py) requires 58 cases per route and installation.
Both runs on the `ed2301d8` executables matched on all 928 cases.

* **Correctness.** Read LF or, with `-z`, NUL records. Accept a final
  fragment. Parallel mode takes the next record per column, shares a
  single reader among standard input columns and leaves exhausted
  columns empty. Write a row exactly when at least one column supplied
  a record, including an empty one. Serial mode (`-s`) writes one
  terminated row per opened operand, even for an empty file. Cycle the
  last `-d` byte list within each row, starting over for the next row.
  Default to tab. An empty list or a backslash followed by zero emits
  no separator in that slot. Check every escape, repeated and abbreviated
  options, grouped flags, `--`, status, diagnostics and 64 KiB splits.
* **Races.** Replace a pinned later operand during a blocked write.
  The active command sees the original and the peer sees the replacement.
  Check both modes, hard links to stdout and the [terminal EOF](#terminal-eof)
  boundary between shared and separately opened readers.
* **Faults.** Reject a trailing backslash. Parallel open failures
  precede all output. Serial open failures report the operand, skip
  only that file and leave a failing final status. Read and write
  errors stop processing. Check the accepted one-byte prefix, failure
  at a separator and final LF, full and nonblocking sinks and disconnects.
* **Deadlocks.** Observe completed rows before EOF and drain two
  independent writers in each order. With finite inputs each published
  parallel row reduces the total remaining record count. Each serial
  step consumes a record, finishes an operand or stops with an error.

Use the assumptions for [record reversal](#record-reversal), including
eventual I/O service. Assume representable assembled rows and independent
external producers that can supply each requested record. A producer
waiting for the very row it must complete is outside the model. See the
[compiled checks](../release-mir/README.md#pasting-records).

### Column layout

The 20 contracts apply to both `column` and `rustbox-primitives column`.
Run `--column-operations` in the [guest](column_cli.py). The
[reader](primitive_cases.py) requires 48 cases per route and installation.
At `1ff601f7`, two runs matched on all 384 cases. The 416
[record reversal](#record-reversal) checks also matched across two runs.

* **Correctness.** Collect LF records, including final unterminated
  records, in operand order. Drop ASCII blank lines unless `-e` is set.
  Plain output uses the next multiple of eight above the widest cell.
  Divide the requested width by that stride and clamp the result to
  one through the number of records. Fill down or, with `-x`, across.
  The last `-c` overrides `COLUMNS`. An invalid environment value falls
  back to 80. An invalid requested width fails. Table mode starts with
  `-t` or a comma-split `-N` heading. It ignores grid order and width
  after validation. Split on ASCII whitespace and omit empty fields,
  or split on each byte in `-s` and keep empty fields. Pad to the maximum
  display width for each field before the next separator (`-o`, default
  two spaces). Omit trailing padding. Preserve the original bytes,
  including malformed UTF-8. Use Rustbox cell widths, including width
  one per undecodable byte. Check long and short spellings, repeated
  values, abbreviations, `--`, errors, help and version.
* **Races.** Hold the first input open, replace the second operand
  and start an independent reader. The waiting process must see the
  original file and the peer must see the replacement. Reject hard links
  to regular output. Verify the workspace after each case.
* **Faults.** No heading or data may appear after an input failure.
  Charge each retained record its byte length plus 32 and each retained
  field another 32 against a 32 MiB input budget. A heading comes from
  the argument list. Independently cap each rendered row at 32 MiB
  before LF, counting the actual padding, separators and cell bytes
  once. Reject an oversized row before writing any of it. Keep completed
  rows. Check every byte at the limit, both input charges, and the exact
  prefix on a failed write. Check status and diagnostics for read errors,
  aliasing, missing inputs, full sinks, disconnects and nonblocking writes.
* **Deadlocks.** Formatting waits for the last EOF. Each refill or
  consume step decreases the record reader's remaining work. Splitting,
  measuring and rendering traverse finite slices and ranges. Each scan
  consumes a nonempty cell. Check independent sinks with both drain
  orders and stop on the first write error.

The [compiled checks](../release-mir/README.md#column-layout) use the
same input and scheduling assumptions as [record reversal](#record-reversal).
Assume Linux argument lengths below the row limit, sufficient memory
for buffered records and tables, and the Rustbox width function returning
zero through two cells. The two budgets bound logical charges and output
bytes. Neither is a ceiling on process memory. Guest watchdogs were
extended to 650 seconds for concurrent runs. The progress argument
depends on finite input and eventual external service.

### Graph ordering

Run `--tsort-operations` in the [guest](tsort_cli.py). All 1,488 checks
passed at `f53011b3`. The [reader](primitive_cases.py)
requires 93 cases per route, directly, through `rustbox-text`, through
`rustbox-primitives` and through both. The 32 contracts include the two
direct information requests counted under [help and version](#help-and-version-replays).

* **Correctness.** Split on space, tab and LF. Preserve CR, NUL and other
  bytes within names. A self-pair declares a name. Every other pair adds
  one directed edge. On all 64 graphs on three declared nodes, including
  a non-UTF-8 name, duplicate alternate edges. Check each witness against
  the current edges and remove one copy of its closing edge. Require each
  name once in an order respecting every surviving edge. On successful
  I/O require status 1 exactly when a cycle was reported. Also check a
  4,097-node chain, empty input, explicit stdin, a leading dash after
  `--`, a read boundary at 16 KiB and both information flags.
* **Races.** Graph and queue state belong to one invocation. Replace the
  named input while output is blocked. The caller must retain its result
  and an independent caller must see the replacement. Assume stable
  contents on the opened inode and separate input and output streams.
* **Faults.** Reject odd token counts, invalid arguments, missing files,
  directories and failed reads, including EAGAIN after a valid pair.
  Emit no order on input failure. Check full and nonblocking sinks,
  disconnects and a one-byte limit on results and cycle diagnostics.
  Completed writes can survive a later error. A failed diagnostic still
  leaves a nonzero status. Check the directory snapshot after each case.
* **Deadlocks.** Block two callers on results and separately on cycle
  diagnostics. Resume one and disconnect the other in either order.
  The [model](../release-mir/README.md#sorting-and-grouping) bounds
  predecessor search by fresh links. Emitting a node or cutting an edge
  decreases the number of remaining nodes plus edges.

Assume finite input, fair scheduling, eventual service or failure for
Linux I/O, finitely many interrupts and room for the Rust vectors, map,
queue and output buffers. This excludes allocator aborts, concurrent
in-place edits, permanently stalled pipes and a specific tie order.
The model relies on byte equality in the interner, a permutation of
the names from sorting and the Rust collection contracts.

### Map indices

At `750ae2ee`, `FxMap` stored entry indices in 32 bits. Live indices
4,294,967,294 and 4,294,967,295 could be mistaken for deleted and empty
slots. The [regression](../../engines/primitive-core/src/fxhash.rs)
`slot_markers_are_outside_the_entry_arena` fails on that implementation.
Run `cargo test --frozen -p rustbox-primitive-core fxhash::tests`.
At `f53011b3` the slots use `usize`, adding four bytes per slot on
both targets. Each entry contains a hash of at least eight bytes.
[Checked marker values](../release-mir/SlotIndex.lean.in) exceed every
possible index under the Rust vector byte limit.

For a small reproduction, in a disposable copy of `750ae2ee` change
`u32` to `u8` only between `pub struct FxMap` and the `FxSet` documentation
in that file. Keep the hash unchanged. Rebuild `rustbox-primitives`,
`awk`, `bc`, `flex`, `m4` and `sed`. Run [the same cases](slot_cli.py)
with `--map-slots` in each guest. The 255th and 256th entries now reach
the two markers. This simulates the index boundary without allocating
billions of entries.

Across four installations the narrowed build failed 100 cases. Repeated
names appeared twice in `tsort`, `ptx` printed ignored words and `awk`,
`gawk`, `bc`, `flex` and `m4` lost entries. All 64 controls passed,
including lookup after moving an entry on deletion, `sed` patterns and
a deterministic sparse `shuf` permutation. All 164 cases passed on three runs
with identical logs on the unmodified release binaries. Every failure
in the reduced-width replay left the workspace unchanged. The reader
requires the six executable hashes, status, output checks, diagnostics
and unchanged workspace. This checks the shared representation only.
The other callers' complete contracts remain open.

Other tables have separate bounds. [The comparison commands](../../applets/grep/src/compare.rs)
limit each side to 2¹⁸ lines before calling [the classifier](../../engines/diffy/src/lib.rs).
Each `diff`, `sdiff` or `diff3` comparison can classify at most 2¹⁹
records, including both sides. [The depmod reader](../../applets/archive/src/kmod.rs)
caps System.map at 64 MiB. Each indexed line contains at least the
ten bytes of `__ksymtab_`. Both bounds keep indices below the reserved
32-bit value. These arguments do not bound generated `jq` objects or
the number of parser states in `bison`.

### UUID generation

Run the [guest checks](uuidgen_cli.py) for both `uuidgen` and
`rustbox-primitives uuidgen`. The [reader](primitive_cases.py)
requires 76 cases per route per install. The 55 installed calls per
route use the installed provider. The 21 controlled calls use the
[clock fixture](clock_fault.rs) after an unmodified relink matches
that provider byte for byte. Bind both hashes to the guest log.
With executables from `82546768`, all 608 cases passed twice with
identical logs. Each run included 440 installed calls and 168 calls
using controlled time.

* **Correctness.** Accept at most one mode and no operands. Default
  to version 4. A positive count must fit the target word. Use the last
  count and reject zero and overflow. Check all five groups, lowercase
  hex, the DCE variant, version, terminating LF and the synthetic node
  bit on versions 1 and 6. Independently decode timestamps from the text.
  Bound live samples by the guest clock before and after invocation.
  For versions 1 and 6 the clock counts 100 ns intervals since
  1582-10-15. For version 7 it counts milliseconds since 1970-01-01.
  Exercise exactly zero, the last 60-bit or 48-bit value, one earlier
  than zero and one beyond the maximum. Reject out-of-range clocks.
* **Races.** Use separate outputs and process-local state. Block the
  first writer and run a peer. Check the success and failure streams
  independently with both drain orders. The entropy source and wall
  clock are kernel inputs. A clock may repeat. No global order or
  collision-free guarantee is assumed.
* **Faults.** Fail on a zero or failed random read, even at maximum
  count. Check EIO and EAGAIN. Clock failure stops time modes before
  output. The random mode needs no clock. Check full and nonblocking
  sinks, disconnection and the one-byte prefix accepted before failure.
* **Deadlocks.** Each row requests a finite number of bytes. Require
  eventual entropy service, finite interruption, returning clock calls
  and a writer that eventually progresses or fails. A failed row
  terminates the command. On success the remaining count decreases.
  Assume sufficient memory for arguments, the name input and a row.

The [compiled checks](../release-mir/README.md#uuid-generation) also
follow the name modes. Compare MD5 and SHA-1 outputs against Python
`hashlib` for all four namespace aliases, explicit UUIDs, raw bytes,
empty and long names and hex input. Invalid hex or missing arguments
must fail before output. The name-based rows remain open pending
end-to-end checks of the digest implementation and hex decoding.
These tests make no claim about cryptographic strength.

### UUID parsing

Review `uuidparse` and `rustbox-primitives uuidparse` separately. Each
route has 16 contracts. Direct help and version use the shared replay.
The [guest](uuidparse_cli.py) and [reader](primitive_cases.py) require
38 cases per route on each of the four installations.

* **Correctness.** The last `-o` or `--output` selects a nonempty
  comma-separated list of UUID, VARIANT, TYPE and TIME. Ignore ASCII
  case in column names. Keep order, duplicates and input spelling.
  Pad nonfinal columns to at least 36, 9, 10 and 32 bytes respectively
  before the separating space. With `-r` or `--raw` omit padding.
  With `-n` or `--noheadings` omit the heading. Check repeated and
  abbreviated flags, invalid options, invalid columns and `--`.
  Operands are whole fields. Without operands, split LF records on
  space, tab, CR and form feed. Skip empty words and accept a final
  unterminated record. Vertical tab stays in the word.
* Accept exactly 32 hexadecimal digits in groups of 8, 4, 4, 4 and 12
  separated by hyphens. For malformed input use `invalid` in each
  derived column. Only DCE identifiers have a type. Only DCE versions
  1, 6 and 7 have a UTC time. Check every variant byte and version,
  every single-position corruption and both length errors. Encode 24
  known instants from the Gregorian epochs, including the maximum
  timestamp of each layout and ticks just before Unix time zero.
  Round down to microseconds and allow years longer than four digits.
* **Races.** Compare device and inode of the open descriptors before
  any heading or read. Require stable descriptor bindings, regular file
  identities, separate diagnostics and exclusive output. Refuse aliases
  even through hard links. A supplied operand or information request
  leaves stdin unused. Check those controls with aliased descriptors.
* **Faults.** Fail on a metadata error before delivery. On overlap
  require status 1, the input/output diagnostic, zero input offset and
  unchanged files. Check read failure, failed headings, operand and
  information writes, disconnection, full and nonblocking sinks, and
  the exact accepted prefix after a one-byte write.
* **Deadlocks.** Refuse regular file feedback even with no headings.
  A finite serviced input may pause after a complete line. Require a
  reply before EOF. Exercise independent readers in both drain and
  disconnect orders. Assume returning system calls, enough space in
  memory for the options, longest record and expanded row, and peers
  that eventually service or disconnect blocked streams. Exclude
  externally arranged pipe cycles. Each refill or chunk advances the
  [record reader](#record-reversal). Nonempty words consume input.
  Each iterator visits finitely many operands, bytes and columns.

At `7b140ddd`, 24 appends grew a 37-byte input to the 4 KiB test limit.
The reader advanced past the original end in every failure. All 16
controls passed. At `82546768` the [compiled checks](../release-mir/README.md#uuid-parsing)
reject the old paths with and without headings. The expanded 304 cases
passed twice with identical logs and matching executable hashes.

### Random identifiers

The [guest checks](effects.py) run `--mcookie-operations` on each
installation. Exercise `mcookie` directly and through `rustbox-primitives`.
Each route has five contracts covering generation, extra operands, invalid
options, help and version. All 128 cases passed at `1ebb1e7a`.

* **Correctness.** Default invocation and `--` print 32 lowercase hex
  digits and LF. The [implementation reader](../release-mir/cookie_path.py)
  follows both dispatches, options and the 16-byte request through the
  single write. The [fill proof](../release-mir/CookiePath.lean.in) checks
  the order and size of the returned bytes. The [hex proof](../release-mir/byte_iter.lean.in)
  covers both digits of each byte. Seven path theorems passed and 15
  mutations were rejected per target.
* **Races.** Two writers with separate streams can both reach a blocked
  write. Disconnect one and resume the other in both orders. Check each
  output independently. No uniqueness guarantee is implied.
* **Faults.** Inject EIO, EAGAIN or an empty kernel reply. Require status
  1, a diagnostic and no identifier. Information requests and argument
  errors still work when the random source fails. Check full, closed and
  nonblocking sinks and a failed write after one digit.
* **Progress.** A positive kernel reply shortens the unfilled suffix.
  EINTR retries the same suffix. Assume successful allocation, a finite
  number of interruptions, fair scheduling and eventual service or failure
  from Linux and each output stream. The random source may wait for kernel
  initialization. The source's statistical properties are outside this review.

### Configuration queries

`getconf` accepts a system variable or a path variable plus one path.
The [guest checks](getconf_cli.py) exercise 17 system names, including
both page-size spellings, and four path names. Each route also covers
help, version, invalid options, missing and extra operands and both
variable-class errors. These 112 contracts include the two direct
information requests already counted in the shared replay.

At `2d8387f9` a failed `sysinfo` yielded successful page counts, including
zero on ARM64 and values greater than physical memory on x86_64. A failed
`sched_getaffinity` produced a successful count of one. Each of the four
variables failed on all 16 combinations of route and installation.
At `f72cdecb` all 848 guest cases passed twice, with 784 controls unchanged.
Run `--getconf-operations` in a disposable two-CPU guest. The
[reader](env_cases.py) requires 53 results per route and the installed
command and dispatcher hashes.

* **Correctness.** Return the value and LF, including `undefined` for a
  negative limit with unchanged zero errno. Check the target musl constants,
  standard search path, word size and both reduced process limits. Use
  the calling process's affinity for both musl CPU variables, including
  under a single-CPU restriction. The count can differ from `nproc --all`.
  Convert total and free RAM from one Linux sample using its memory unit
  and the page size. Compare total pages with guest MemTotal. Free memory
  changes during the test, so check decimal output and its upper bound.
  The [compiled checks](../release-mir/README.md#configuration-queries)
  distinguish the two fields.
* **Races.** Resolve the path once with `O_PATH` and use the resulting
  descriptor for `fpathconf`. Hold the first successful query in its
  output write. Replace a symlink with a dangling one. A second query
  must report ENOENT before the first resumes or loses its reader.
  Each system result describes its own sample.
* **Faults.** Force EIO at each dynamic kernel query. Require status 1,
  empty stdout and the corresponding Linux errno diagnostic. Check
  confinement failure, missing paths, a full sink, short writes and
  diagnostic failures. A delivered output prefix can remain. Verify
  that the fixture tree is unchanged after each case.
* **Deadlocks.** A FIFO requires no writer. The descriptor closes before
  output and no caller needs the blocked peer to make progress. The
  affinity buffer doubles from 128 bytes up to 131,072 bytes on EINVAL.
  Assume successful startup, stable argument bytes, sufficient memory,
  the target Linux and musl layouts, returning kernel and libc calls,
  finite interruptions, fair scheduling and eventual service or failure
  of independent streams. Broken-pipe cases ignore SIGPIPE.

### Hostname

With zero operands, `hostname` prints the raw Linux UTS name followed by LF.
One operand requests a change and produces no output on success. An empty
name and a single dash are operands. The first `--` ends options even
after an operand. Thus `hostname -- --` sets the two-byte name `--`.
Before the marker, invalid options fail and information requests take
precedence over changing a name. Extra operands fail without a change.

At `b596d1f0` the parser accepted `hostname NAME --` but startup dropped
the caller's permission to set the name. The kernel returned EPERM and
the old name remained. This affected all 48 trials with `node`, a dash
and the empty string. At `2d8387f9` these forms use the same startup
profile as `hostname NAME`. The profile retains only the relevant bit
from the caller's effective capabilities. An unprivileged setter still
fails. All 704 other observations were unchanged.

Run [the guest test](hostname_cli.py) with `--hostname-operations` only
in a disposable Linux UTS namespace. It restores the original name.
The [reader](env_cases.py) requires 47 cases directly and through each
of `rustbox-env`, `rustbox-primitives` and both together, with hashes of
all three entry points. All 752 cases passed twice across the four
installations. The 24 operation contracts include two direct information
requests checked by the common replay. The [compiled checks](../release-mir/README.md#system-names-and-host-identifiers)
cover the startup decision, option routing and the two syscall paths.

* Check status, both streams, the resulting name and the working tree.
  Use NUL-free bytes including invalid UTF-8 and LF. Require success
  through 64 bytes and EINVAL at 65. Confinement and injected syscall
  failures preserve the old name. Failed output may leave a prefix.
* Assume Linux serializes name replacements and takes one consistent
  snapshot per successful `uname`. A later change may supersede a setter
  immediately. Hold a reader at its output write or a rejected setter
  at its diagnostic. A peer must set and read the new name before the
  blocked writer resumes or loses its reader. On resumption the first
  reader still delivers its original snapshot.
* Assume fixed arguments, environment and namespace membership, enough
  memory, successful dispatch, fair scheduling, returning kernel calls,
  finite interruptions and independent output sinks that eventually
  accept data or fail. The broken-pipe tests ignore SIGPIPE to observe
  EPIPE. A sink left full indefinitely can still block delivery.

### Host identifier

The [guest test](standard_cli.py) runs `hostid` directly, through
`rustbox-env`, through `rustbox-primitives` and through both. Each route
checks eight cases in an isolated Linux guest. A missing or three-byte
`/etc/hostid` uses the local address fixture. An exact or overlong file
returns the first four bytes as a little-endian integer printed in eight
lowercase hexadecimal digits with a newline. Check both files and the
working directory after every invocation.

At `dd30826c`, injecting EIO into the four-byte read produced 32 false
successes. Simulating a zero-byte reply after the positive size check
produced 16 more. This models truncation before the first read. Failing
`openat` produced another 16, at the initial pin on ARM64 and at the
reopen on x86_64. At `1ebb1e7a`, all 64 faults return 1 with empty
stdout and a diagnostic identifying the failing operation or premature
EOF. All 64 ordinary controls pass on both revisions.

At `f53011b3`, [25 more cases](hostid_cli.py) per route and installation
passed twice with identical logs. Run `--hostid-operations` in the guest.
The [reader](primitive_cases.py) checks all 400 observations per run.
Five contracts per route cover the identifier file, extra operands,
invalid options, help and version. Direct help and version are also
part of the shared replay and count only once.

* **Correctness.** Check the option terminator, abbreviated information
  flags, invalid options and attached arguments. The [compiled checks](../release-mir/HostId.lean.in)
  follow the option and file decisions. The [decoder and formatter](../release-mir/Identity.lean.in)
  cover all four-byte values, including zero and the largest unsigned ID.
* **Races.** Hold a Linux write lease until the reader tries to reopen
  the pinned inode after checking its size. Replace the pathname and run
  a peer before releasing the lease. The peer must print the new ID and
  the original reader must print the old one.
* **Faults.** At that same point, truncate to zero, one, two or three bytes.
  Require status 1, a truncation diagnostic and no identifier. A failed
  output after one byte leaves just the accepted prefix. Check failed
  information writes and diagnostic delivery as well.
* **Deadlocks.** A positive read consumes part of the remaining four
  bytes. Stall independent callers on output or diagnostics, drain or
  close their readers in either order and check nonblocking failure.

Assume Linux descriptor and procfs semantics, independent streams, a
stable regular file after pinning except for the truncations above,
sufficient memory, fair scheduling, finite interruptions and eventual
I/O completion or failure. Arbitrary in-place writes can mix versions.
Missing or short files enter address lookup. All four decisions for
that fallback remain open. See [resolver inputs](#resolver-inputs).

### Resolver inputs

[Run the guest checks](hostid_cli.py) with `--hostid-operations`. Exercise
`hostid` address fallback, `who --lookup`, `pinky --lookup`, the default
resolver in `dig`, `host` and `nslookup`, and hostname downloads in
`curl` and `wget`. Each uses the four routes above. All eight can read
`/etc/resolv.conf`. All except the three query commands can read
`/etc/hosts`. That gives 13 caller and file pairs per route.

* **Correctness.** A missing optional table supplies empty input. A failed
  read cannot stand for an absent file. The [loopback fixture](../rootfs/dns.py)
  checks a numeric kernel name with both tables unusable, a local alias
  with multiple answers and an unusable resolver, default service with
  both files absent, search and retry, and TCP after a truncated UDP reply.
  The expected ID uses the first IPv4 answer in host byte order with its
  two halves exchanged.
* **Races.** Hold a write lease until the pinned file is reopened for
  reading. Atomically replace its pathname with a FIFO and start a peer.
  The original read must still see the injected EIO on the regular file.
  The peer must reject the FIFO. Downloads run separate A and AAAA
  queries, so a second query after replacement also sees the FIFO.
* **Faults.** Fail an 8 KiB read or supply a FIFO from the outset. Require
  status 1, empty stdout and the exact diagnostic for the selected file.
  For downloads check both child diagnostics when applicable, the final
  error and preservation of the previous output. Check the workspace,
  login record and table identity after each invocation.
* **Deadlocks.** A nonblocking writer detects and releases an unexpected
  FIFO reader. During replacement, release the lease before waiting for
  either process. Waiting for the peer first timed out on both targets
  because the original download held the output directory lock while
  waiting for the test to release its lease.

At `f53011b3` all 208 read faults failed the checks, including 96 false
successes, and all 208 FIFO cases admitted a reader. At `2aea719d` all
416 passed, along with 208 replacements, 80 address cases and the 400
identifier controls. The [compiled decisions](../release-mir/README.md#system-names-and-host-identifiers)
reject sending a read failure down a success path or opening a nonregular
file. Assume Linux pin and lease semantics, finite files, sufficient
memory, fair scheduling and eventual I/O service. The 32 routes stay
open in all four dimensions. Separate opens may observe different versions.
In-place changes, arbitrary DNS replies, partial success across address
families and progress with stalled services still need review.

### Stream checksums

Run `--sum-operations` with the [guest driver](effects.py). The
[reader](primitive_cases.py) requires 289 results per installation. All 1,156
passed at `dd30826c`. Exercise `sum` directly, through `rustbox-hash`,
through `rustbox-primitives` and through both. Each route covers the
default, `-r`, `-s`, `--sysv`, flag order, named files, standard input
including repeated `-`, invalid arguments, help and version.

* **Correctness.** The [independent calculation](sum_cli.py) uses division
  and remainder for BSD rotation and addition modulo 2^16. System V adds
  modulo 2^32 before folding with end-around carry. Check the 32-bit wrap,
  empty input, exact and adjacent 512 and 1,024 byte block boundaries,
  the 8,192 byte read boundary, names and column widths. The byte count
  must fit in 64 bits for either algorithm.
* **Races.** Block the first output, replace a later pinned input and
  read the replacement in a separate process. On resume the first
  process uses the old inode. Disconnecting its reader leaves the
  replacement intact. Assume stable contents on each pinned inode.
  Separate lookups need not see one snapshot.
* **Faults.** Reject a missing input, a directory, injected EIO and
  EAGAIN after a prefix. Suppress the failed result, continue with
  later inputs when diagnostics succeed and return failure. A failed
  diagnostic or output stops the command. Check a full sink, broken
  pipes, nonblocking writes and a one-byte prefix before a write error.
* **Progress.** With finite input and operands, a positive read consumes
  bytes. EOF or a reported input error finishes an operand. A failed
  write terminates. Assume successful allocation, the supported Linux
  ABI, fair scheduling and independent streams whose opens, reads and
  writes receive service or return errors. An unattended FIFO can wait
  indefinitely.

Run `python3 tests/qualification/sum_length.py` with Rust 1.99. The
[test](sum_length.py) compiles both source loops with the byte counter
initialized to 2^64 − 2. Supply zero, one, two, three or 8,192 bytes.
At `4f1c1a91` nine results were wrong with overflow checks disabled.
At `dd30826c` both compiler settings pass. An overflowing chunk never
reaches the digest callback. The [implementation check](../release-mir/sum_path.py)
ties both count branches to the [proof](../release-mir/SumPath.lean.in).
The word proofs cover the BSD step and System V fold.

For a separate guest regression, change only those two initial counts
in test builds of each revision. On all four routes, feed one, two and
three zero bytes to both `sum` modes and `cksum -a bsd` and `-a sysv`.
All 64 one-byte controls pass on both builds. The 128 larger inputs
produced incorrect block counts on the old build. Also feed two zero
bytes to `cksum -a crc`, `crc32b`, SHA-224/256/384/512 by algorithm,
`-a sha2 -l BITS` and the four standalone SHA-2 names. All 224 silently
accepted overflow. On the fix all 352 return 1 with empty output, the
expected diagnostic and unchanged workspace. The unmodified guests
also compare ordinary results against a bitwise CRC, zlib and hashlib.
Only the length paths have been reviewed for these other callers.
All four decisions remain open for `cksum` and the SHA-2 names.

### Implicit time inputs

Run [the timezone suite](zone_cli.py) with `--zone-inputs` in the
disposable guest. The [reader](zone_cases.py) requires 504 results per
installation, including each direct and dispatch route. Without `TZ`,
a FIFO at `/etc/localtime` must have no reader. A nonblocking writer
detects and releases an incorrect reader. Check UTC fallback against
`TZ=UTC0` or, for `uptime`, bracket the invocation with the guest clock.
Preserve the FIFO identity and workspace.

**Transition selection.** Follow [RFC 9636 §3.2](https://www.rfc-editor.org/rfc/rfc9636.html#section-3.2).
Before the first transition, time type zero applies even when it marks
daylight time. With no transitions a valid nonempty footer supplies the
rule for the entire timeline. Without that rule use type zero.

Exercise all 52 routes with a daylight first type and with both a fixed
footer and an empty footer. Compare reports with equivalent fixed offsets.
Check the exact time for `date`, the live clock bracket for `uptime` and
the file timestamp for `touch`. For `cal` and `ncal`, compare a [test
relink](#uptime) just before UTC New Year with an explicit year and month
on the installed binary. A named zone also checks `date` one second
before, at and one second after the first transition. Require the same
zone and session bytes and identities after the calls.

The `524124fa` binaries failed 432 cases across all 14 callers. Each
installation failed 52 daylight-first cases, 52 footer cases and four
named-zone calls before the transition. The 1,232 controls passed.
The `dd156b32` builds passed all 1,664 cases including 48 controlled calendar
calls. The reader rejected 1,890 individual log omissions and the
previous executable hashes.

**Changes across New Year.** The [TZif v3 extension](https://www.rfc-editor.org/rfc/rfc9636.html#section-3.3.2)
permits a transition clock outside its calendar day. On all 52 routes,
use a footer whose January 1 start occurs at 21:00 UTC on December 31.
Use the controlled clock for `uptime`, `cal` and `ncal`. In addition, check
each `date` route one second before, at and after two starts and an end.
The expected times use fixed UTC instants and the offset before the change.

At `dd156b32` each installation failed all 52 footer probes and 20 direct
rule probes. All 2,016 cases passed at `3f90872c`, including 80 controlled
calls. The reader rejected 2,242 single omissions and the old hashes.
The [compiled checks](../release-mir/README.md#civil-time-and-date-formatting)
leave general zone decoding open.

At `32d951c4`, 208 probes connected through `who`, `uptime`, `pinky`,
`find -daystart`, `date`, `stat`, `ls`, `dir`, `vdir`, `du`, `touch`,
`pr`, `cal` and `ncal`. Another 16 connected to the locale archive when
`date` formatted a locale-dependent field. At `3ca50500`, all 224
rejected the implicit pipe before opening it. A missing or unusable
zone retains the existing UTC fallback. A missing locale retains the
built-in formatting. These checks do not establish correct interpretation
of arbitrary timezone or locale data.

The other 32 probes passed on both revisions. For `date -f`, an explicit
FIFO at the same path must consume the supplied timestamp and finish at
EOF. With a write lease on a regular zone file, replace the pathname
and require a second reader to finish first. The original and new offsets
produce 05:30 and 18:00 respectively at the same instant.

At `21ff8548`, 528 timezone checks produced a wrong timestamp or
calendar field across the four installations. The parser accepted
out-of-range fields. For example, the minute field in `TST0:2147483647`
wrapped during multiplication and turned midnight into 00:01.
At `47981a5e` all 528 passed and the 464 controls stayed green.
The changes affected `date`, `dir`, `du`, `find`, `ls`, `pinky`, `pr`, `stat`,
`uptime`, `vdir` and `who`. The cases for `touch`, `cal` and `ncal` were
controls. Every result must match its route and executable digest.

Use the [Linux time field ranges](https://man7.org/linux/man-pages/man3/tzset.3.html).
Standard and daylight offsets allow hours through 24. A transition
time may use signed hours through 167. Minutes and seconds must be
below 60. When no matching zone file exists, malformed specifications
use Rustbox's UTC fallback. Compare output, status and diagnostics
against a UTC invocation, bracket the live clock and check the workspace
and session record. For `date`, also check exact civil timestamps for
both offset signs at 24:59:59 and both signs of the transition limit.
These checks assume a fixed environment and stable input bytes.
A matching result can hide a change smaller than the command displays.

### Uptime

Run [the installed cases](uptime_cli.py) with `--uptime-operations` on
each profile and ABI. The [reader](users_cases.py) requires 65 installed
cases and nine cases with controlled clocks on each of four routes.
It checks the installed executable digests separately from the test
binary digest.

**Concurrent replacement.** Check both live and archive mode with either
`/etc/localtime` or a named zone. Hold a write lease until the first reader
has pinned the zone, load file or database. Replace all three paths and
finish a second reader. Reap a child listed in both databases before
releasing the first reader. Check the exact reports within clock brackets,
the pinned bytes and the replacements. In live mode the peer counts the
child and the resumed reader skips it. Both archive readers count it.
The 128 additional cases bring the total to 1,104. The reader rejected
each of 1,138 single omissions from the guest logs.

The race decision assumes stable process arguments, environment, credentials,
mount namespace and descriptor ownership. Linux preserves each pinned
object through reopen. Regular inputs can be replaced between opens, with
no in-place writes to pinned objects. A procfs read, clock sample, zone
lookup attempt and PID probe each have their own observation time. A
reused PID refers to the process present at the probe. The report can
therefore combine different generations of its inputs. Assume independent,
serviced streams, outputs disjoint from inputs and fair scheduling.
General time interpretation, fault handling and progress for arbitrary
named streams remain open.

**Split archives.** With the same FIFO selected explicitly and as the
system database, pause the archive reader within a native boot timestamp.
Confirm the pipe has drained, the reader is waiting in `read` and neither
output stream contains data. A live peer must reject the FIFO before the
writer resumes. Then finish the record, close early or inject an I/O error
on the final byte. Only complete scans may print a report. Check that the
last positive boot record in file order wins, including when it is older
than the first or in the future. Without a positive record the duration
must be unknown. Check the FIFO identity and both statuses and diagnostics.
These 80 cases bring the total to 1,184. Removing any one of the 1,218 log
lines failed review.

**Clock selection.** Bracket each invocation with independent readings of
wall time and Linux `CLOCK_BOOTTIME`. Allow the observed whole seconds
within that interval. Reject backwards motion or excessive drift. With
`TZ=UTC0`, check the entire time and session prefix and the load fields.
At `d6f32df8`, live input incorrectly replaced kernel uptime with a stale
boot time or reported a future one as an error. At `d1ce4fc8` the 32
failures passed and the 48 controls stayed correct. An explicit filename
selects archive semantics, even when it names the live file. A future
archive timestamp produces an unknown duration, status 1 and a diagnostic.

**Controlled clocks.** Keep the release libraries in both build trees.
The [sweep](sweep.py) uses [a control link](clock_link.py) that must
reproduce the installed binary byte for byte. A second link adds a
[test wrapper](clock_fault.rs) for `clock_gettime`. Only that copy reads
`TEST_CLOCK`. The installed binaries stay unchanged. Each process runs
with the original command name and arguments. An archive read exits
with a distinctive failure if it consults the boot clock.

A failed wall clock must stop both input modes before output. A failed
live boot clock must produce an unknown duration and an error even with
a valid boot record. A failed output takes precedence over that diagnostic.
Check exact lines at zero, just before and at one day, and at the maximum
signed second. Include fractional seconds, local offsets crossing midnight,
truncated load fractions and the largest accepted load. Check the database
identity and bytes, load contents and workspace after each case. At
`21ff8548` all 832 installed and 144 controlled checks passed.

**Load input.** A successful report must contain all three averages.
In a private guest mount, inject read and metadata errors, use a FIFO,
and supply short, empty, joined, overflowing and malformed fields.
Require status 1, empty stdout, the exact diagnostic and an unchanged
input and workspace. At `d1ce4fc8` a writer observed 16 FIFO readers
and 128 other cases returned false success. At `32d951c4` all 144 passed
and 112 controls stayed correct. A write lease holds the first reader
after pinning while another reads the new file. Check both triples.
Repeat with a replacement FIFO. The peer must refuse it without
connecting to the writer while the original reader finishes normally.
Check the two integer overflow stages, scaling overflow and a malformed
suffix after multiple 8 KiB reads. With three valid leading fields, a
sparse 128 MiB input succeeds. One extra byte must cause EFBIG before
any report. Check the prefix, size, inode and change time of both files.
Assume stable procfs links, finite reads and release of the lease.

Accept nonnegative decimal fields separated by ASCII whitespace. A
decimal point requires a digit after it. Truncate after hundredths and
reject values exceeding the unsigned 32-bit range in hundredths. The
[release library checks](../release-mir/core_tools.rs) cover the maximum,
both overflow stages and every possible byte after a third decimal.

**Options and output.** On `53790b4b`, all 704 installed checks passed.
Exercise short, long and attached option errors, extra operands and
information flags, including broken output and diagnostic streams.
An explicit `-- -` selects a literal filename. Two boot records around
one user must produce the last positive boot and a singular user count.
Block two report writers, drain one pipe and close the other in both
orders. Also check a full nonblocking pipe, a full device, the first
byte left after a short write, and write failure taking precedence over
unknown boot time. Require an unchanged workspace after every call.

The [compiled checks](../release-mir/UsersPath.lean.in) cover clock
selection, option branches, field arithmetic, line layout and output
status. They assume the resolved local timestamp, a complete iteration
over three load fields and the release formatter's display semantics.
General timezone interpretation and end-to-end input parsing remain
open. Progress requires finite input, service of blocked writes and
returning clock calls. Injected failures cover the relinked executable.

### Implicit account inputs

In a private guest, run [the session driver](users_cli.py) with
`--account-inputs` and `--users-operations`. Replace one implicit file
at a time with a FIFO. A nonblocking writer detects and releases a
reader if one connects. Reject any connection even if the command exits
normally. Check status, both streams, FIFO identity, the restored file
and the workspace. Use all four invocation routes on each installation.

At `53790b4b`, 352 calls reached a FIFO in place of `/etc/passwd` or
`/etc/group`. The callers were `ls`, `dir`, `vdir`, `chown`, `chgrp`,
`install`, `ginstall`, `getfacl`, `setfacl`, `chacl` and `chroot`.
For a missing operand require the ordinary missing-file error. For
`chroot`, use a disposable empty account database and require rejection
of an unknown user. These cases exercise lookups before an error. They
do not establish successful ownership, ACL or root changes.

Another 96 calls reached a FIFO on the short and long `pinky` paths
or on the `who` group and kernel boot-time paths. Test the existing
fallback for unavailable information, a regular `/proc/stat` with
a known boot time, and an explicit session FIFO at `/etc/group`.
A write lease on the password file holds a long listing during a
replacement. The second listing must read the new full name before
the first resumes and reads the original name.

At `21ff8548` all 352 account checks and 1,424 session checks passed,
including the 448 former failures. The [reader](users_cases.py) also
rejected all 1,996 single-line omissions. The [compiled checks](../release-mir/ZonePath.lean.in)
assume stable descriptor ownership and procfs links, returning metadata
and regular reads, eventual lease release and service of explicit streams.
A missing or unreadable optional file can still omit information.

### Session listings

The [users checks](users_cli.py) run in the disposable guest with an
unused `/var/run/utmp`. Invoke `--users-operations` for each installation.
Exercise `users` directly, through `rustbox-env`, through
`rustbox-primitives` and through both. The [reader](users_cases.py)
requires 196 results per route plus four for each of the two routes to
`utmpdump`. Check the installed and test executable digests separately.
Of 792 checks per installation, 744 exercise installed commands and
48 use the [clock fixture](#uptime). A literal dash selects a file
named `-`. An empty tail after `--` selects live input. A write lease stops a named reader after
pinning. A second reader must return the replacement contents before
the original is released.

**Native timestamps.** At `3ca50500`, x86_64 widened the signed
seconds field as unsigned. A pre-epoch session appeared decades later.
In an explicit uptime archive a trailing boot at −1 displaced an
earlier valid boot. Check a trailing zero separately. On ARM64 a real
boot at the minimum signed second also triggered a second, inferred
boot. At `53790b4b` all 40 x86_64 and eight ARM64 failures passed
on the same files and routes. The native dump retained its UTC output.

Check every line in `who`, `who -b` and `pinky -fq` against the guest
UTC calendar on both sides of the epoch and at both signed 32-bit
limits. Exercise times outside those limits on ARM64. For the native
minimum, reduce the time modulo the Gregorian 400-year cycle before
asking the guest for month, day, hour and minute. A live boot record
must produce exactly one row even when the kernel also supplies a time.

**Default input and explicit streams.** At `08b655d6` all 112 probes saw
a FIFO reader at the implicit path. A nonblocking writer could connect
and release the command. At `93a4f639` the seven requests on each route
rejected it before opening for read. Check `users`, `who`, `who -q`,
`who -m`, `who am i`, `uptime` and `pinky` for status 1, empty stdout,
exactly `expected regular login database` and LF on stderr, the same
FIFO inode and no workspace change. An explicit operand can still name
a FIFO with a cooperating writer.

**Active names.** Type 7 requires a name before the first NUL with at
least one byte outside the ASCII whitespace set 9, 10, 12, 13 and 32.
At `93a4f639`, 112 listing and 32 terminal login checks failed. At
`50c87dea`, a field of padding no longer triggered a PID probe,
contributed an empty entry to a listing or count, or obscured a later
terminal login. Test spaces across the full field and mixed whitespace.
Keep the original bytes of valid names for `logname`. For `users`, remove
trailing spaces only.

**Terminal selection.** At `50c87dea`, 48 invalid operand pairs reached
a truncated default file. Another 48 cases included a different terminal
or counted its user. At `d6f32df8` the 96 failures passed and 1,120 controls
were unchanged. Interpret the advertised two operands literally as
`am i`. Reject other pairs before opening the database, even after `--`.
Use a fresh pseudoterminal and put a longer line with the same suffix
before the exact match. Require the exact line alone for `-m` and
`am i`, and one name and a count of one for `-mq`. A missing terminal
produces no match. A truncated final record suppresses the listing.
These are partial checks. Terminal reassignment, lookup failures, the
other record types, formatting and interactions with other flags remain open.

**Clock failures.** A login or boot timestamp comes from the record.
Only the idle column needs the current time. Inject a wall clock failure
after a control relink reproduces the installed executable byte for byte.
Require exact counts for `who -q`, `--count FILE`, `-mq` and `-qaH`. A
truncated record and a full output device must retain their own errors.
Check default and short listings, named boot time and `pinky -fq`.
The controls `who -u` and `pinky -f` must still report the clock error
with no output. At `47981a5e`, the clock error displaced the expected
result in 160 cases. At `524124fa` all 160 passed and all 1,664 controls
remained correct across four installations. Removing any one of 1,858
log lines invalidated the evidence.

**Counts.** Use the [confined session reader](../../crates/rustbox-sys/src/stream.rs)
for live and named input. Keep duplicate names in input order and
filter inactive PIDs only in live mode. Replace each file under a write
lease and require a second invocation to count the new file before the
original resumes. Split a record after byte 57. Require no early output,
then complete it or close the writer. Interrupt output inside the names,
at the start of the total and before the last newline. Compare the exact
prefix. Block a peer writer while another fails on a full device, a
closed pipe or a full nonblocking pipe. Exercise both release orders.

On the `524124fa` executables the expanded session suite passed 2,288
checks. The reader rejected the earlier scope and all 2,322 individual
log omissions. Exercise `who` on the same four routes as `users`.
Require `--count` to preserve input order and duplicates, remove trailing
ASCII whitespace and keep non-UTF-8 bytes. Separate names with one space,
then write LF, `# users=`, the decimal count and LF. Empty live input
produces a blank line and zero. A missing named file fails before output.
Count mode takes precedence over `--all`, `--heading` and host lookup.
Test repeated flags, options after operands, literal dash, a full-width
name, ten users and the three-byte help prefix. The single-letter
`--h` is ambiguous with `--heading`.

The count contracts assume finite input, stable pinned contents, valid
distinct input and output streams, available memory, a record count
below 2⁶⁴ and the PID probe result at each observation. Concurrent
replacement can change what a later invocation sees. Progress requires
fair scheduling, returning kernel calls and service or failure of
explicit pipes. The terminal-filtered cases use a stable pseudoterminal.
Keep those operations open for changes in terminal association.

**Named reports.** Supply boot, run level, old and new clock times,
init, login, active, blank and dead sessions in a single file with
ignored records. Check the selected lines in file order, including
column widths, state, PID, host, process ID field and signed exit data.
Compare short and long headings, the three message option spellings
and the precedence of `-d` and `-a` over `-s`. Hold the pinned input
while a second caller reads its replacement. A split input must keep
the boot report buffered until EOF and discard it on a truncated tail.
Check the exact prefix after a failure inside the heading, inside a
host and before the final newline. Exercise both release orders with
blocked writers, a full device and a nonblocking pipe.

Across the four installations of `524124fa`, the 512 additional checks
bring the session suite to 2,800. The reader rejected all 2,834 single
line omissions. The [selector proof](../release-mir/README.md#session-listings)
checks the destination of each record. The 64 named report contracts
remain open for the full formatting and output paths, including device
metadata and idle times where applicable.

**Report writes.** Run `pinky -fw` with two rows and compare the host
and display bytes with `-fi`, which omits the remote field. Check exact
user matching, repeated operands and `-s` after `-l`. Hold a reader on
the original file while a peer reads an empty selection. Test both
`pinky` and `who` with interrupted line, host, display and LF writes.
For `who` also stop before the closing parenthesis. Verify each prefix,
the diagnostic, the exit code and the unchanged input. The expanded
suite passed 3,088 cases across four installations. The reader rejected
all 3,122 single-line omissions. Keep the added 12 `pinky` contracts
open pending checks of the format and selection logic.

**Column limits.** Fill all 32 user and line bytes and all 256 host bytes
without NULs. Require byte preservation for non-UTF-8 names, stop at an
embedded NUL and keep a tab immediately before trailing ASCII spaces.
Check both signed PID limits, including the 11-byte negative value in
a ten-byte minimum column, and suppress the idle and PID columns with
`-su`. With these 80 additional cases the four installations passed
3,168 checks and the reader rejected 3,202 individual log omissions.
The [layout proof](../release-mir/README.md#session-listings) checks
the order and widths for every combination of report settings.

**Options shared with logname.** On each route test the first information
flag after operands and before an invalid option, the shortest long
prefixes, attached values, unknown short and long options, extra operands
and the end marker. Information output returns zero on success. An
invalid request or failed write returns one. Check the exact usage,
version and diagnostics. [Paired writers](boundary.py) on separate pipes
must finish independently on drain, disconnect, full sink or nonblocking
backpressure. Assume valid descriptors, fair scheduling, sufficient
memory, finite arguments and eventual service or failure of I/O. The
compiled entry checks cover early returns before database access.

At `71516f3d` all 64 injected I/O errors on live PID probes led to
success. The commands printed a nonexistent session or included it in
their counts. The regression puts a printable entry before that record,
then checks `users`, `who`, `who -q` and `uptime` on all four routes.
Require status 1, empty stdout, exactly `session probe: Linux errno 5`
and LF on stderr and no change to the file or workspace. Explicit files
bypass live probes. At `adec5462` all 416 original checks passed.

For each reader, supply a complete record and one byte of the next.
Inject EIO only on the read requesting the remaining 399 bytes on ARM64
or 383 on x86_64. Require status 1 and exactly `read: Linux errno 5`
and LF on stderr. The buffered commands `users`, `who`, `who -q`, `uptime`,
`pinky` and [`logname`](#terminal-login-fallback) must withhold output.
For `utmpdump FILE`, directly and via `rustbox-primitives`, require the
same complete UTC line as for the single record alone. EOF after the
extra byte must preserve that line and report truncation. If the first
line goes to `/dev/full`, the write error takes precedence and the reader
must stop. Check that file identity, contents and workspace survive.

The live check uses signal zero for positive PIDs. Success or EPERM
indicates a process at lookup time. ESRCH omits the record. Other errors
stop the scan before output. A separate permission-denied case retains a
live session. This assumes Linux returns those codes faithfully and that
the PID namespace matches the database.

For live sessions an absent database is empty. A missing explicit file
is an error. Use the active name rule above. For the default
file omit sessions whose positive PID is absent. With an explicit file
retain those sessions even when naming the default path. Test a live
parent, an impossible positive PID and nonpositive IDs. Check sorted
bytes, duplicates, trailing space removal, embedded NUL, a full field,
non-UTF-8 input and an option-like filename after `--`. Compare exact
status, stdout, stderr, database contents and workspace. Check failures
at the first write, a space, partway through a name and the newline.
A file limit must leave exactly the accepted prefix.

Feed one record and 57 bytes of a second through `/proc/self/fd/0`.
Observe an empty input pipe and the reader waiting in `read` on fd 0.
Require another listing to finish and both output pipes to remain empty.
Completing the input must produce both names in order. Closing it early
must report truncation with no listing. Separately block a live reader
in `write`, replace the database and require a second reader to finish
with the replacement contents. Drain the pipe for the original result
or disconnect the reader and check the broken pipe error.

**Scope of the four decisions for users.** The [compiled checks](../release-mir/README.md#session-listings)
assume the same ABI as the [terminal tests](#terminal-login-fallback),
faithful kernel replies and library operations, sufficient memory and
finite input. Each listing uses its own input and output descriptors.

* Correctness covers the selected multiset in unsigned byte order,
  including duplicates. Separate names with one space. End a nonempty
  listing with LF. An empty list emits no bytes.
* Race freedom assumes stable contents, file types and PID assignments.
  Under a write lease, replace a pinned live file with a FIFO. The peer
  must reject the FIFO while the original is still waiting. Release the
  lease and require the old contents. Pinning relies on Linux O_PATH
  and procfs descriptor identity. PID reuse and in-place edits are outside
  the model.
* Fault handling covers pin, metadata, reopen, record, probe and output
  decisions. Inject EIO on metadata and require status 1, empty stdout,
  the exact fstat diagnostic and unchanged input. Scan failures precede
  output. Writes can leave an accepted prefix.
* Deadlock freedom assumes fair scheduling and eventual I/O service,
  EOF or error, including release of leases. The implicit file needs
  no pipe writer. Named streams require service. Record reads consume
  bytes or terminate, callbacks return and output consumes a finite list.
  A permanently stalled external service has no completion guarantee.

### Native session dump

The [guest checks](utmpdump_cli.py) use `--utmpdump-operations` for each
installation. The [reader](users_cases.py) requires 37 checks directly
and 37 through `rustbox-primitives`, including executable digests. All
296 passed at `d6f32df8`. The [compiled checks](../release-mir/README.md#native-session-dump)
use the same kernel and input assumptions as [session listings](#session-listings).

* **Correctness.** Read stdin by default or with `-`. After `--`, accept
  a filename beginning with a dash. Reject extra operands. Use the
  [shared option rules](#session-listings). Pack both Linux layouts
  independently. Compare exact UTC output against Python calendar
  arithmetic for signed seconds including both 32-bit endpoints,
  the leap day in 2000 and dates outside that range on ARM64. Check
  IPv4 and IPv6, a negative PID, field widths, first NUL, full fields
  and replacement of bytes outside printable ASCII with `?`.
* **Races.** Replace a named input during the lease break. A second
  process reads the replacement while the first retains the original.
  A stalled reader on a separate pipe cannot delay its peer. Assume
  independent descriptors and stable underlying contents.
* **Faults.** Compare status, stderr, output and the workspace snapshot.
  Reject an output hard link to the input before writing. Inject stat
  and read errors. Require the accepted prefix on a file size limit.
  A late error preserves earlier complete lines as specified in the
  [shared reader tests](#session-listings).
* **Deadlocks.** Observe the first complete line before completing
  the next record. Check the reader in the input syscall, run a peer,
  then finish the record or close the stream. Exercise blocked writes,
  disconnects and nonblocking output. Assume finite records, fair
  scheduling and eventual I/O service, EOF or error.

### Audit UID lookup

`logname` must use the first matching account for a valid audit UID.
Only a missing `/proc/self/loginuid` or the unset marker `4294967295`
permits [terminal fallback](#terminal-login-fallback). An unknown UID
must fail even when the terminal has a matching session. Require EOF
within 32 bytes. A failed read or a valid prefix of a longer file
cannot identify a user. Check the selected file type before reopening
any of the three inputs so a FIFO cannot wait for a writer.

The [guest](logname_cli.py) mounts a private fixture over procfs with
a link to live descriptors on a second procfs mount. It never writes
the kernel login ID. The 16 cases per route include duplicate accounts,
UID 4294967294, an unterminated final record, read errors in both
files, a full output sink and three FIFOs. Two Linux write leases
per route stop the reader between pinning and reopening the UID or
account file. Replace its pathname and require a peer to return the
new name before releasing the first reader to return the old name.

At `4f783526`, empty, malformed and unreadable IDs produced 48 false
successes and oversized IDs produced 16 more. All 48 FIFO probes
observed a reader. At `08b655d6` the extended suite passed 400 account
checks twice, including 32 replacement pairs. It also tests UID zero,
overflow, exactly 32 bytes, lookup without a terminal, missing selected
and unselected account files, pin failure, skipped rows and a matching
row crossing the 65,536-byte buffer boundary. These observations assume valid account records with nonempty
names, finite regular files with stable contents, independent opens,
working leases and eventual I/O service.
Separate pins do not give a common snapshot of multiple files.

### Terminal login fallback

The [guest checks](logname_cli.py) exercise `logname` directly, through
`rustbox-env`, through `rustbox-primitives` and through both. Run
`--logname-operations` only in the disposable Linux sweep guest with
no usable login ID, an unused session database and devpts mounted.
The terminal is the slave of a fresh pseudoterminal. Match its name
without the `/dev/` prefix against the session line. A candidate record
must pass the [active name test](#session-listings). Return the first match only after
a complete scan. This test assumes the guest's little-endian Linux
utmp layout with 400 bytes per record on ARM64 and 384 on x86_64.

The 20 cases per route include absent and empty files, no input terminal,
wrong lines, inactive and empty records, competing matches, a full
32-byte name and a non-UTF-8 name terminated by a NUL. Truncation before
or after a match and a [read error](#session-listings) after a match
must fail with no name on stdout. Check exact status,
bytes, diagnostics, terminal settings, file contents and workspace.
A full sink must fail on the first write. With a four-byte file limit,
the name `tess` must remain when writing the newline fails.

For the two scheduled cases, observe the first caller blocked in a
write to a full pipe. Replace the database with a new inode. Require
a peer on the same terminal to return the new name before servicing
the first caller. Draining the pipe must deliver the original name.
Closing the reader instead, with SIGPIPE ignored, must give a broken
pipe diagnostic and status 1. These observations assume visible
procfs, fair scheduling, finite regular files and a serviced error
stream. They do not cover edits during the scan.

A third schedule replaces the session file between pin and reopen.
The 1,008 checks include 400 account checks, 336
terminal checks and 272 [option checks](#session-listings). The
[reader](logname_cases.py) requires both profiles and architectures,
all routes and the installed digests.

**Scope of the four decisions.** The [compiled paths](../release-mir/README.md#terminal-login-fallback)
select the name and require each write to succeed. Independent readers
use their own terminal observations, pinned descriptors and private
buffers. Failed reads stop lookup. A write fault preserves the accepted
prefix. The audit read has a 32-byte limit. Positive refills and record
consumption decrease the [record reader](../release-mir/RevPath.lean.in)
bound, and the session reader spends a step at each complete record.
Account lookup makes at most one more record request than there are
rows. Assume sufficient memory, a stable terminal binding, valid account
and utmp layouts, separate sinks, returning kernel operations and finite
interruptions. Concurrent in-place edits, terminal reassignment, shared
output streams and resource exhaustion remain outside these contracts.

### Hexadecimal fractions

At `44c7be76`, the [shared parser](../../engines/primitive-core/src/extfloat80.rs)
read `0x0.08` as one half. The first zero after the point takes a place
even when it adds no significant bits. The correct value is 8/256.
At `a0f71aa8` the position advances independently of the first nonzero
digit. A discarded low digit still contributes to rounding.

The [guest regression](hexfloat_cli.py) checks status, stdout, stderr
and the unchanged working tree. On each old installation it found four
wrong `printf` results, eight incorrect `seq` starts or steps, one wrong
`m4` expansion, four `sleep` deadlines, four missed `timeout` expirations
and eight wrong `watch` headers. Each primitive runs directly, through
its group, through `rustbox-primitives` and through both dispatchers.
The macro processor has one route. All 116 failures reproduced across the
four installations. The [log reader](hexfloat_cases.py) requires all 47
checks per installation to pass and binds the nine entry names to their
two providers.

The short timer input `0x0.0000008p10` denotes 1/32768 second. On the old
source the duration parser returned exactly 512 seconds. The four-second
guest deadline only limits the test. The expiration comparison assumes
the guest schedules the timer before the 0.4-second child completes.
The non-expiration control uses an immediate command and a five-second
interval. The `watch` cases include its 100 ms minimum.

A subsequent check on `4ef11e3f` found a separate exponent error.
For each of 250,000, 250,001 and 262,145 places, move a one that many
hexadecimal positions to either side of the units place. Supply the
opposite power of two in the exponent, four bits per place. All six
results must equal one. The first two did, but the parser capped the
exponent at one million before cancellation. On each installation `m4`
printed `16.000`, `0.062`, `inf` and `0.000` for the other four cases.
All exited zero with empty diagnostics and an unchanged workspace.

The fix at `c4c4f964` uses signed 128-bit arithmetic and a limit beyond
any shift possible in a 64-bit slice. The [compiled checks](../release-mir/README.md#hexadecimal-fractions)
reject restoration of the old limit in either direction. The 24 new
checks pass the long operands through `m4` on stdin. All 188 checks passed across the six commands.

The five other consumers receive numbers in individual arguments.
A [separate guest run](hexfloat_cli.py) with `--hexfloat-arguments`
covers four routes each for `printf`, `seq`, `sleep`, `timeout` and
`watch`. In these Linux guests with 4 KiB pages, a compensated one
of 131,071 bytes fits in 32 pages with its terminating NUL. Check the
printed one, one-second watch header or successful command status as
applicable. The 131,072-byte and 250,013-byte operands must instead
produce `E2BIG` on launch, before any parser runs. All 80 launches and
160 kernel rejections preserved the workspace. The [reader](hexfloat_cases.py)
checks all 60 results per installation against the executable digests.
These launch limits depend on the guest configuration.

Run `python3 tests/qualification/hexfloat_values.py` for a separate
[exact rational comparison](hexfloat_values.py). The original 13,293
signed conversions and 4,875 durations exposed 1,145 conversion and
4,800 duration discrepancies at `44c7be76`. The expanded test includes
compensating exponents near the subnormal and overflow boundaries,
huge exponents of either sign, zero, comma separators and discarded
digits. It checks consumed length, range flags and binary64 bits. On
`4ef11e3f` there were 32 conversion and five duration discrepancies.
On the fix both overflow modes passed all 13,369 conversions and 4,883
durations.

The [release library comparison](../release-mir/core_tools.rs) exercises
49,728 cases per installation at `07c052d2`. Construct hexadecimal
values just below, exactly at and just above the midpoint between
adjacent binary64 values. The expected encoding follows from the lower
value's integer bit pattern, its parity and the side of the midpoint.
Cover every normal exponent, every subnormal leading bit, both signs,
dot and comma separators, signed zero and overflow. Check the result
bits, range flag and consumed length before a trailing byte.

The [rounding proof](../release-mir/README.md#hexadecimal-fractions)
applies to all 21 hexadecimal input routes for `printf`, `seq`, `m4`,
`sleep`, `timeout` and `watch`. Keep all four decisions open on these
rows. The complete scan through normalization, malformed syntax,
consumer-specific conversions and output or child interactions need
further evidence. The [wait contract](#sleep-waits) begins after
duration conversion.

### Decimal fields

At `7a071980` the shared parser replaced integer digits with zeros
or dropped fractional digits once its buffer held 800 bytes. Even an
integer one preceded by 800 zeros became zero. Capping the exponent
magnitude at 100,000 also changed a quarter to 2.5 for a significand
of 25 followed by 99,999 zeros and exponent −100,001. The
[fix](../../engines/primitive-core/src/extfloat80.rs) at `4ef11e3f`
passes the entire scanned field to the binary64 converter. A non-dot
separator requires a copy with that byte replaced. Missing digits after
an exponent marker leave the marker and optional sign unconsumed.

The [regression](decimal_cli.py) checks `m4` directly and six primitive
commands directly, through each applicable dispatcher and through both.
The [reader](decimal_cases.py) binds the ten names to two providers and
requires all 65 cases for each installed profile and architecture.
On each old installation four `printf` cases, eight `seq` cases,
one `m4` expansion, four `sleep` waits, four `timeout` outcomes,
eight `watch` headers and four `flock` schedules failed. The four
corrected installations passed all 260 checks.

The timer tests distinguish one nanosecond from a pending 60-second
request. Both can reach the syscall and report the same injected error.
Observe `sleep` waiting twice before canceling it. With a long deadline,
`timeout` must let a 0.1-second child finish. With the short deadline,
it must expire before a 0.4-second child finishes. These observations
assume timely scheduling of the guests and their children.

For `flock`, hold the exclusive lock on one open file description.
Pass another to the child. Observe the retry sleep before releasing the
first lock. After the child exits, a conflicting nonblocking attempt
must still fail while the parent retains the second description. Use
the local guest filesystem, visible procfs and no other lock holders.
Check output, status and the unchanged workspace. The watchdog cannot
establish progress under arbitrary contention.

Run `python3 tests/qualification/decimal_values.py` to compare consumed
length, sign, range status and binary64 bits against exact rational
values. The old overflow-checked parser disagreed on 11,307 of 22,062
cases. Both overflow modes passed on the fix, including a decimal
midpoint, a nonzero tail beyond 100,000 positions, comma separators and
incomplete exponents. The [compiled paths](../release-mir/README.md#decimal-fields)
cover the cursor and field selection. All four decisions remain open.
Full conversion semantics, allocation failure, extreme precision,
competing timers, interrupted commands and general progress are outside
this evidence.

### Named lock targets

At `81afc9a9`, [flock](../../crates/rustbox-sys/src/primitives/locking.rs)
opened a pathname for data before starting the acquisition clock. A FIFO
without a writer could stall even `-n` or `-w .05`. In the [guest test](flock_cli.py)
a nonblocking writer connected in 64 cases across the four installations
and four dispatch routes. The writer releases a blocking open. The
read-write range lock could connect to the FIFO by itself. The reader
connection is the failure in all four modes. Separately, a conflicting
write lease signalled its owner in 16 cases. Each command waited for
the lease release and then ran despite the nonblocking request.

The named target contract permits a new regular file, an existing regular
file or a directory with suitable access. A symlink may resolve to an
existing supported target. Deliberately reject devices and dangling links
even when another implementation could lock a device or create the
missing referent. The old build ran the command on `/dev/null` in 16
cases and created the missing referent in 16 others. Inherited descriptor
mode has a separate contract.

* **Correctness.** Create exclusively or inspect a metadata-only pin.
  Reopen the selected object through procfs. Check ordinary, shared and
  byte-range cases, command output and status, and unchanged fixtures.
* **Races.** Use a hard link and a symlink for immediate and timed
  conflicts. Observe a kernel lock wait before renaming the file and
  installing a FIFO at the old name. A second open description must be
  excluded from the original inode while the command runs and must be
  able to acquire it after exit.
* **Faults.** Require status 66, no command output and the specific
  open error on failed metadata, descriptor exhaustion during reopen,
  invalid targets and a conflicting lease. The two new failure paths
  account for 32 checks with different setup on the old build.
* **Deadlocks.** The metadata-only pin cannot establish a FIFO data
  connection. Reopening uses nonblocking mode. Assume a local filesystem,
  a functioning procfs, eventual kernel service and fair scheduling.
  The timeout bounds contention after opening. An untimed wait still
  needs its peer to release the lock.

The [reader](env_cases.py) requires 17 named cases on each of four routes
per installation, including eight preserved controls per route.
At `972efe95`, all 272 cases passed twice with matching logs. The
reader rejected 608 omissions, duplicates and binary hash changes.
See the [compiled checks](../release-mir/README.md#named-lock-targets).
All four decisions remain open. Owner death, descriptor inheritance,
arbitrary lock conversions, remote filesystems and the complete
command lifecycle need further evidence.

### Lock timing

At `972efe95`, a failed clock read could turn a successful Linux lock
or unlock into status 65. An inherited file description retained the
change after the applet exited. A named invocation skipped its command.

* **Correctness.** The syscall decides whether the lock changed. A
  positive timeout needs a starting clock. Quiet blocking and immediate
  calls need no clock. With `--verbose`, print the measured duration
  truncated to microseconds or `flock: elapsed time unavailable`.
  Check command output after both fork and direct exec.
* **Races.** Keep the inherited description open in the parent. After
  the child exits, try an exclusive nonblocking lock through a second
  open. Probe BSD locks with flock and Linux OFD locks with a conflicting
  POSIX record lock. No third party changes either description.
* **Faults.** The [clock wrapper](clock_fault.rs) can fail the first or
  second monotonic sample, supply a known interval crossing a second,
  or exit 99 on any sample. The [control relink](clock_link.py) must
  match the installed bytes before adding the wrapper. Require status
  65 and errno 5 on a failed deadline sample before acquisition or
  during contention. Check status, both streams and fixture contents.
* **Deadlocks.** With a peer holding the lock, immediate conflict must
  return the requested exit code without waiting. Timed retries assume
  an advancing clock, finite interruptions and serviced kernel calls.
  Blocking calls still require peer release. Verbose output requires a
  serviced stream or a reported error.

The [guest checks](flock_cli.py) add 27 cases per route, including four
unmodified descriptor controls. Of the 432 additions, 128 falsely
reported failure after a change, 32 skipped a command, 32 failed before
locking and 96 read an unnecessary clock on the old build. At
`fa8ab744` all 704 cases, including the 272 named checks, passed twice
with identical logs on ARM64 and x86_64 in both profiles. The reader
rejected 1,484 deletions, duplications and hash changes. The
[compiled checks](../release-mir/README.md#lock-timing) cover selected
control paths. Concurrent changes to the inherited description, upgrades,
output failure after a change and command lifetime remain open.

### Named command lifetime

At `fa8ab744`, a failed launch left the parent holding the named lock
while it wrote to stderr. A reader needing that lock before draining the
pipe could wait forever. The [guest](flock_cli.py) fills the error pipe,
observes the blocked write in procfs and tries an independent exclusive
lock before reading any bytes. It checks the exact diagnostic and status
after draining, then probes again. Both BSD and OFD locks blocked the
probe on all four routes in both profiles and architectures. The 128
failures comprise 96 missing executables across ordinary fork, `-o` and
`-F`, and 32 cases without enough descriptors for the launch pipe.

* **Correctness.** A missing program reports status 69 with ENOENT.
  Pipe exhaustion reports 69 with EMFILE. A live shell announces its PID
  and waits on stdin. Check the PID against the wrapper, then request
  exit 23 or self-termination with SIGKILL. A waiting parent returns
  137 for that signal. With `-F` the caller observes the signal directly.
* **Races.** From successful exclusive acquisition to command return,
  the peer must remain excluded while the command is live. Verify the
  child has a descriptor for the inode except with `-o`, where the
  waiting parent alone retains the lock. Require availability after
  process exit and during the blocked launch diagnostic. The pass
  assumes local Linux locks, a stable regular file, a surviving wrapper,
  normal exec and wait semantics, and a single command that neither
  changes its lock nor passes its descriptor on to another process.
* **Faults.** A failed verbose write to `/dev/full` returns 1, reports
  ENOSPC and leaves no command marker. Verify the lock is free during
  that diagnostic too. Each case checks unchanged fixture contents.
* **Deadlocks.** The [compiled checks](../release-mir/README.md#named-command-lifetime)
  require release before the launch error handler. Command termination,
  finite interruptions and service or failure of external I/O remain
  assumptions. The reader can now take the lock before serving stderr.

At `7f889c56`, all 1,056 checks passed twice with identical logs. These
include 352 lifetime checks and the 704 earlier cases. The reader
rejected 2,188 omissions, duplications and hash changes. Another 160
[writer checks](boundary.py) passed across all four routes with both
lock methods. Only the race decision passes for this scope. Lost startup replies, unexpected wait
errors and descendants retaining descriptors need further work.

### Sleep waits

At `a0f71aa8`, [sleep](../../applets/primitives/ports/sleep.rs) blamed
a failed realtime clock read when `nanosleep` returned EIO. At
`7a071980` it emits `sleep: cannot sleep: Input/output error` followed
by a newline and exits with status 1. The
[guest test](sleep_cli.py) forces only the wait to fail in the child.
It exercises whole and fractional seconds, a nanosecond carry, each
larger unit, a hexadecimal interval and a saturating sum. These eight
failures on each route reproduced the incorrect diagnostic 128 times.
The same injection checks that zero totals and invalid input never
wait. Check both invalid arguments in order even after seeing a valid
interval. Require empty stdout and an unchanged working tree.

At that revision the [reader](sleep_cases.py) required 56 observations per
installation across direct, group, primitive and combined dispatch.
The ordinary finite wait uses the unmodified kernel. For cancellation
the parent observes its child in `nanosleep` through procfs, sends
SIGTERM and requires signal termination without output. The watchdog
bounds the test. This schedule assumes a runnable parent, procfs
visibility, default signal disposition and eventual kernel service.

Run `python3 tests/qualification/sleep_service.py` to check the
[accumulator and retry loop](sleep_service.py) with scripted kernel
replies. Both overflow modes pass 160,380 sums and 2,268 traces
through 1,024 interruptions. Check the exact remainder on each retry
and immediate return after success or any of six terminal errors.
The model supplies initialized normalized remainders on EINTR. See the
[compiled checks](../release-mir/README.md#hexadecimal-fractions) for
the dispatch to the wait and the failure branch.

At `7a071980`, running the service test with `--saturation` exposed an
ordering error. Increasing the request from `(i64::MAX, 999999999)` to
`(i64::MAX + 1, 0)` lowered the nanoseconds to zero without increasing
the seconds. At `4ef11e3f`, the default test includes that case.
The [wrapper](../../crates/rustbox-sys/src/primitives.rs) now saturates
the whole duration. Only `sleep` can pass more than the signed maximum
to this wrapper. The sampling loops use signed seconds (`top`, `free`)
or a positive 32-bit delay (`vmstat`, `iostat`). The `watch` interval
is bounded to a day and `tail` requests one second.

At `3f90872c`, stopping a process in `nanosleep` and continuing it
could produce EPERM. Linux uses [restart_syscall](https://man7.org/linux/man-pages/man2/restart_syscall.2.html)
to account for time spent stopped. At `07c052d2` the sleep policy admits
that call. The guest observes the wait and confirms the stop before sending
SIGCONT. Require at least half a second for the finite sleep, a second
report from each sampler and the appended line from a stopped follower.
Across the four installations this corrects 16 cases each for `sleep`,
`free`, `vmstat` and `tail -f`, plus eight each for `top` and `iostat`.
The 16 `watch` controls pass under their separate policy.

The reader requires 108 observations per installation. Of these, 100
use installed programs. Eight use a [test handler](sleep_signal.rs)
after a control relink matched the installed executable byte for byte.
Observe the wait again after each of two acknowledged SIGUSR1 deliveries,
then check elapsed time or cancel. Hash both versions separately.

The four `sleep` routes share this contract for waiting and cancellation.

* **Correctness.** Start with normalized duration contributions. Sum with
  saturation, skip zero and retry only EINTR with the returned remainder.
  The signed limit bounds the request. The elapsed lower bound applies
  within the kernel's supported timer range, assuming the service
  conditions in the [compiled checks](../release-mir/README.md#hexadecimal-fractions).
  A successful wait returns zero without output. Numeric conversion
  remains a separate open operation.
* **Races.** Each process owns its request and kernel replies. A second
  caller finishes while the first is stopped, and cancellation proceeds
  while a peer is stalled writing a diagnostic. Assume independent output
  streams and default termination signals. A pending SIGTERM on a stopped
  saturated wait terminates it on continuation without output.
* **Faults.** A terminal wait error returns 1 with no stdout and only
  the accepted prefix of the diagnostic on stderr. Exercise draining,
  a disconnected reader with SIGPIPE ignored, a full nonblocking pipe
  and a one-byte file limit. Require unchanged input files throughout.
* **Deadlocks.** The wait holds no lock or peer resource. Each retry
  consumes one interruption. Assume sufficient memory, fair scheduling,
  eventual continuation or termination, finitely many interruptions and
  eventual completion or failure of timer and output requests. There is
  no upper bound on scheduling delay.

### Captured command output

At `7f889c56` the parent could lose the exec status reply after a successful
launch. On ARM64 and x86_64, in both profiles, a separate probe observed
`watch` (direct and shell) and `m4 esyscmd` waiting for a child in
`pipe_write`. The parent held the read end of the same pipe and could
only drain it after the wait. An eight-byte child write completed.

The [regression](capture_cli.py) injects EIO on the status read in the
disposable guest. The read used four bytes at `9521f2ae` and one at `eddbc4c5`.
A 512 KiB writer stalled 32 `watch` calls across four
routes and four `m4` calls. At `9521f2ae` all 120 cases passed twice.
The [reader](env_cases.py) requires exact results and executable hashes.
The workspace snapshot includes the input and a pre-existing download
destination.

* **Correctness.** Normal runs deliver the full payload twice for a stable
  `watch -q 1` and once followed by `sysval` zero for `esyscmd`. Output
  limits, other transformations and option combinations remain open.
* **Races.** An exec may have happened before the parent detects the error.
  Its effects can persist. The checks assume single-threaded launch, private
  pipes with close-on-exec and no competing reaper.
* **Faults.** A lost reply returns EIO. The checks require status 1, no
  stdout and the expected diagnostic for `watch` and `ldd`. The `m4`
  invocation emits a warning, reports `sysval` 127 and exits zero. In the
  offline guest `curl` and `wget` retain the destination after both DNS
  attempts fail. Resolver rejection alone cannot identify a launch failure.
* **Deadlocks.** The [compiled order](../release-mir/README.md#captured-command-output)
  closes the unread pipe before waiting. Progress requires a scheduled
  child that exits on a disconnected pipe, eventual service of other I/O,
  and a functioning wait. A child can ignore write errors or wait forever
  on another resource. All four decisions remain open.

### Launch error reporting

At `9521f2ae` the child tried to write four bytes of errno and exited 126.
When the write failed, the parent saw the same EOF as on successful exec.
The [guest tests](capture_cli.py) failed 64 cases across the four installs.
At `eddbc4c5` all 520 passed twice with identical logs. Each install runs
the 30 capture cases above and five launch cases on 20 routes. The
[reader](env_cases.py) verifies the providers, digests and ordered results.

* **Correctness.** A missing executable gives `watch -xte` status 1,
  `flock` 69, `xargs` and `time` 127. A missing interpreter gives
  `run-parts` status 1 and a launch diagnostic. For real exits 126 and 127,
  `watch`, `flock` and `time` preserve the code, `xargs` returns 123 and
  `run-parts` names the status. Batched `find -exec` returns 1 in all
  these cases and cannot distinguish them externally. Tests check stdout,
  stderr including the format of timing lines, and the directory snapshot.
* **Races.** Each launch uses one temporary shared page allocated before
  fork. The child stores a nonzero errno before exiting on failure.
  The parent checks the word after EOF. This assumes single-threaded launch,
  ordinary standard descriptors, a private close-on-exec pipe, coherent
  zero-filled Linux shared memory and no other reaper.
* **Faults.** Injecting EIO on four-byte writes must leave the missing
  command results unchanged. An ENOMEM return from the four-byte mapping
  request must prevent launch. The 80 allocation cases use a command that
  would append to a sentinel file. Backing storage for successful mappings,
  descriptor close and unmapping are assumed. Fatal signals before error
  publication can leave a zero word.
* **Deadlocks.** The [compiled paths](../release-mir/README.md#launch-error-reporting)
  require publication without a pipe write. Progress still depends on
  scheduler service, eventual exec or exit, finite interruptions, successful
  waits and service of external I/O. The checks leave arbitrary child
  behavior and other caller options open in all four dimensions.

### Xargs empty input

With no input items, `xargs` normally runs the base command once. At
`eddbc4c5` this path skipped the byte limit. The [installed tests](capture_cli.py)
failed 64 cases across the four installations. At `b596d1f0` all 96 passed
twice on the direct route and through the three dispatchers. The
[reader](env_cases.py) also requires all 520 launch and capture cases.

An independent guest probe used `/bin/sh -c 'echo launched >ran'`. The
three argument lengths are 7, 2 and 18 bytes. The three terminators bring
the total to 30. At a limit of 29 the original build created 12 unwanted
files across the four installations. The fix created none. At 30 both
builds created all 12 requested files. With `-r` neither build created
a file at either limit.

* **Correctness.** Count the bytes of every command argument, including
  the command name and one NUL terminator per argument. The default
  `echo` fits in five bytes and prints one newline. Four bytes must fail.
  The [compiled size check](../release-mir/README.md#xargs-dispatch-and-child-outcomes)
  assumes representable sums and the iterator and vector contracts.
* **Races.** The decision uses the owned argument list before submission.
  The tests use an isolated directory and a stable executable search path.
  Concurrent changes to command resolution remain open.
* **Faults.** An over-limit job must exit 1 with a size diagnostic, no
  stdout and no command effects. Empty, whitespace-only and immediate
  `-E STOP` input use a command that would create a marker. With `-r`,
  no job is requested and even a one-byte limit permits a silent exit 0.
* **Deadlocks.** Rejection and skipping require no child or child wait.
  Completion assumes finite input, serviced diagnostics and eventual
  termination of any admitted job. General parsing, prompts, parallel
  schedules and I/O failure remain outside these four partial reviews.

### Timeout signal delivery

At `07c052d2`, the [monitor](../../crates/rustbox-sys/src/primitives/timeout.rs)
called the [verbose reporter](../../applets/primitives/ports/timeout.rs)
before sending a signal. A reader waiting for child exit before draining
stderr could therefore prevent the monitor from terminating the child.
In 64 observations the child remained in `do_sys_poll` with the monitor
in `pipe_write` until the reader drained stderr. Both then made progress.
Waiting until supervision ended to report lost both messages in all 16
group escalation cases. Moving the command into its own process group
instead broke terminal input and session creation.

The [installed checks](timeout_cli.py) fill a 4096-byte stderr pipe,
start a shell and a descendant, and open pidfds for both after the
shell announces their PIDs. A live writer holds the shell's input open
without sending data. Send SIGALRM to the monitor. Require child exit
before draining stderr, including when the shell ignores TERM and the
monitor must escalate after 50 ms. In foreground mode the descendant
must survive. In group mode it must exit. Check exact diagnostics, no
further stdout, unchanged fixtures and status 124 for TERM, 137 for
foreground KILL or termination by SIGKILL for group KILL. Separate cases
exercise a full nonblocking pipe, disconnect, a killed reporter, real
expiry with preserved status, terminal input and `setsid`.

Each of the four routes runs 14 cases per installation. At `07c052d2`
96 cases stalled before delivery, 112 controls passed and 16 reporter
death tests lacked a separate process to kill. At `81afc9a9` all 224
cases passed twice with identical logs. All 64 original observations
also showed child exit before the drain with the expected diagnostics.
The [log checker](env_cases.py) requires every result and the installed
executable hashes. It rejected 512 single omissions, duplicate records
and substitutions of a binary hash.

One full ARM64 observation on the next build received a late KILL
message on nonblocking stderr. The test drained the pipe after monitor
exit, allowing the surviving reporter to write. At `91f9074e` the test
waits for pipe hangup before reading. The expected diagnostic stays
empty. Both 224-case runs on `972efe95` passed.

In a separate experiment a subreaper adopted the stopped reporter
after group KILL. Confirm the new parent and stopped state before
resuming it. Draining the buffer before resumption admitted both
messages in all 16 cases. Keeping the pipe full until hangup admitted
none in the 16 paired cases. An earlier ARM64 attempt without the
subreaper did not establish the stopped state after monitor exit.
The first x86_64 guest in that experiment panicked in
`hrtimer_start_range_ns` before the first test section. Its cause
remains unexplained. The controlled repeat used fresh guests.

With `-v` the command retains its original descriptors and process
group. Only the monitor replaces stdout with a private nonblocking
pipe. It can notify a separate reporter without waiting for stderr.
A dead reporter or a full notification pipe can lose a diagnostic.
Group SIGKILL can terminate the monitor before the reporter writes.
In that case the reporter relies on pipe EOF and the system reaper.
Normal completion waits for the reporter and requires eventual stderr
service or failure. See the [compiled checks](../release-mir/README.md#timeout-signal-delivery).
Keep all four decisions open for each route. Remaining issues include
signal floods, setup failures, arbitrary job control and progress with
a permanently stalled diagnostic consumer.

### Echo output

At `44c7be76`, review [echo](../../applets/primitives/ports/echo.rs)
directly, via `rustbox-text`, via `rustbox-primitives` and through the two
dispatchers in succession. Each route has thirteen contracts. The
following rules apply in combination, including to repeated arguments,
empty fields and non-UTF-8 data.

| Operation | Expected behavior |
| --- | --- |
| `--help` | Only a single argument with option recognition enabled prints help. |
| `--version` | Apply the same rule to the version. Other long-looking words are data. |
| Literal fields | Insert one space between fields and append LF, including for no fields. |
| `-n` | Suppress the final LF. Later options cannot restore it. |
| `-e` | Enable backslash decoding. |
| `-E` | Disable decoding except under the environment rule below. |
| Combined flags and order | Consume a leading run of complete nonempty bundles of n, e and E. The last e or E wins. A bare dash, double dash or invalid bundle starts the data. |
| `POSIXLY_CORRECT` | Presence, even with empty value, forces decoding. Recognize flag bundles only if the first argument is exactly -n. |
| Control escapes | Decode doubled backslash and letters a, b, e, f, n, r, t and v to bytes 92, 7, 8, 27, 12, 10, 13, 9 and 11 respectively. |
| Cancel output | The escape `\c` returns the prefix immediately, including any preceding separator, without later fields or LF. |
| Octal escapes | After backslash-zero take up to three octal digits. Also accept one to three digits starting in 1–7. Keep the low eight bits. |
| Hexadecimal escapes | After backslash-x take one or two hex digits in either case. Without a digit retain both characters. |
| Unknown and trailing escapes | Copy unknown pairs and a final backslash literally. Never continue an escape into another field. |

**Correctness.** Require status zero, exact bytes, no diagnostic and an
unchanged workspace on success. The [guest checks](echo_cli.py) run 62
cases per route in each installation, including every byte encoded both
ways, 8,193 empty fields, large mixed output, and all information paths.
Keep stdin open without supplying data. The [reader](echo_cases.py)
checks the ordered cases, profile, target and installed binary digests.
Run `python3 tests/qualification/echo_render.py` on the build host for
an independent regex grammar. It matched 328,736 renderings in each
overflow mode, including every two-byte suffix after a backslash or
backslash-x within the indicated test words. Only the pure function
receives embedded zero bytes in its inputs.

**Races.** Each process owns its argument vector, environment snapshot,
render buffer and output stream. Stop one invocation in a write to a
filled pipe, observe its syscall, and run a peer with different option
semantics to completion before servicing the first writer. Competing
writers on one sink and asynchronous changes to process memory are
outside this scope.

**Faults.** A failed write gives status 1 and a write diagnostic when
stderr is usable. A failed diagnostic preserves the failure status.
An empty result requires no write. Exercise full sinks, zero, one and
all-but-one byte limits for each output class, retained binary prefixes,
nonblocking backpressure, ignored SIGPIPE and default SIGPIPE termination.
Previously transferred bytes stay published.

**Deadlocks.** The [compiled paths](../release-mir/README.md#echo-output)
check the option and byte loops. The [delivery model](../../proofs/EchoDelivery.tla)
covers 336 states with two independent replies of three and four bytes,
all positive short writes, failures at each boundary, signal termination
and a serviced or failed diagnostic. Under weak fairness both processes
finish. Substituting a peer buffer violates prefix preservation and
withholding completion after a write fault deadlocks. Assume finite
Linux argv and environment within exec limits, successful allocation,
stable locale and environment, finite interruptions, scheduled processes
and eventual service or failure of each write. No deadline or guarantee
for a permanently blocked sink is implied.

### Processor counts

At `ec249ce0`, both Linux guests reported `0-1` in
`/sys/devices/system/cpu/present` and allowed both CPUs. Restricting the
child to CPU 1 correctly changed the default `nproc` result to 1. It also
changed `nproc --all` to 1, despite two installed CPUs. The child exited
0 with empty stderr. Setting `OMP_NUM_THREADS=7` and `OMP_THREAD_LIMIT=3`
gave the same wrong installed count. The direct, environment, primitives
and nested routes failed both cases in all four installations. The parent
retained both CPUs.

At `2833544c`, the [system layer](../../crates/rustbox-sys/src/primitives/processors.rs)
samples the present CPU list before confinement. On these musl targets
both previous sysconf queries reflected process affinity. Keeping the
available and installed samples separate lets the [command](../../applets/primitives/ports/nproc.rs)
select the right one. All 32 failures now pass. The
[guest](nproc_cli.py) now runs 968 checks per installation. The
[review](nproc_cases.py) requires their exact sequence, provider hashes,
and completion for both profiles on each architecture.

At `2833544c`, setting `OMP_NUM_THREADS=1` on two available CPUs
incorrectly reduced the count to one. An unlimited leaf below a parent
with `cpu.max` of `100000 100000` reported two CPUs. Invalid lists such
as `7,0` supplied a minimum, and even a truncated quota with an OpenMP
override produced a successful count. The expanded suite reproduced
80 failures per installation. At `338a341e` all 3,664 checks pass,
including those 320 failures. This includes the original 352 cases,
seven checks per route for changed or damaged quotas, and 134 per
route for arguments and delivery. Both profiles on ARM64 and x86_64
used the same verified executables as the direct sweep.

At `f72cdecb`, `nproc` used the worker pool's fallback of one when
`sched_getaffinity` failed. With an OpenMP minimum of six it printed six.
Both answers looked valid and returned status 0. At `85a9252b`, `nproc`
and `getconf` share the checked affinity query. A failed observation
leaves the available count unknown before the quota walk starts.
An ordinary query returns 1 with empty stdout and
`nproc: cannot determine available processor count` followed by LF.
The installed count still comes from the independent present CPU list.

Force EIO on the default query, with each OpenMP bound and with
`--ignore=1`. Force persistent EINVAL to exhaust mask growth. With
`--all`, require two CPUs under EIO and one after `--ignore=1` under
persistent EINVAL. Check both streams, status, the parent's affinity and
the unchanged working tree. Across four routes and four installations,
the fix passed all 112 checks twice. Both full runs also passed all
3,776 `nproc` and 848 `getconf` cases with identical logs.

At `85a9252b` the implicit `present` sample used the explicit operand
reader before parsing options. A FIFO at that path could wait forever
for a writer. In disposable guests, bind a private directory over the CPU
directory. A nonblocking writer detects and releases an unexpected
reader. All 80 probes observed connections across four routes and four
installations. The 16 regular file replacement controls passed.

At `7b140ddd` the CPU list shares the quota reader. Require a regular
file before opening the pinned descriptor for reading. With a FIFO,
ordinary queries still report two CPUs. Require status 1, empty stdout
and the installed count diagnostic for `--all`. Check the complete help,
version and invalid argument replies and preserve the FIFO inode. For
a regular file, hold a write lease until a caller attempts to reopen
its pin, then replace the name. A peer must report four CPUs and the
first caller must still report three when released. Check the original
CPU list and parent affinity after unmounting. The 96 checks passed
twice in isolation and twice within the 3,872 installed `nproc` cases.
The 848 `getconf` controls also passed twice. Both repetitions matched
byte for byte on each architecture across full and compact installs.

The scoped review covers ten operations for each of `nproc`,
`rustbox-env nproc`, `rustbox-primitives nproc` and
`rustbox-primitives rustbox-env nproc`. The rows distinguish affinity,
cgroup v2 quotas, OpenMP bounds and exclusions, installed CPUs,
installed CPUs with exclusions, repetition and ordering, unavailable
counts, invalid arguments, help and version. Each route has its own
guest observations. The [dispatch check](../release-mir/port_paths.py)
matches the selected handler, confinement, arguments and exit behavior.

Run `python3 tests/qualification/nproc_parsers.py` on a 64-bit host.
It extracts five pure Rust functions and compares their results with
Python integer, interval and grammar checks on 172,968 inputs per build.
Both optimized builds pass, with overflow checks enabled and disabled.
The cases include every byte as a suffix, short strings over a fixed
alphabet and quota, range and list pairs around numeric limits.

Run `python3 tests/qualification/nproc_hierarchy.py` to check the Rust
quota walk with a scripted reader and affinity of nine. Both overflow
configurations pass all 6,561 four-level combinations and 17 boundary
cases. The reader checks the exact sequence of paths and read limits.
It rejects both missing and unexpected reads. The deepest case visits
2,037 files, with the first path occupying 4,094 bytes before its NUL.
These checks assume already pinned file results. The two-CPU guests
exercise actual procfs, cgroup v2 and descriptor reads.

* **Correctness.** A complete Linux list consists of increasing disjoint
  nonnegative IDs or inclusive ranges, separated by commas and terminated
  by LF. Count only IDs in the list. For example, `0,2-4,19,24-26` describes eight CPUs. The installed
  sample bypasses the OpenMP settings. Subtract the requested exclusion
  count and return at least one when a valid count is available.

  The default starts with the affinity count. Walk the unified cgroup
  from leaf to visible root, taking the minimum of the current count
  and each finite quota divided by its period, rounded up. A fractional
  CPU permits a worker for the remainder. An unlimited child still has
  its parent's ceiling. A positive `OMP_NUM_THREADS` minimum can raise
  the resulting count. Apply `OMP_THREAD_LIMIT` last among these bounds,
  so it wins a conflict. Then apply `--ignore`.

  This follows the advertised minimum even when GNU behaves differently.
  On a host with 18 available CPUs, GNU coreutils 9.12 reported 1 for
  `OMP_NUM_THREADS=1`, 5 for `OMP_NUM_THREADS=5,xxx` and 1 for
  `OMP_THREAD_LIMIT=1,3`. Rustbox keeps the available count in all
  three situations. Accept one or more positive decimal u64 values
  with surrounding ASCII whitespace in the minimum list and use the
  first. Accept only a single positive maximum. Ignore an invalid
  setting in its entirety to avoid applying a partial instruction.

  Every nonempty long prefix is unique. Check attached and separate
  exclusions, repeated flags, the option terminator, permutations,
  information requests and malformed arguments. A valid exclusion is
  decimal with optional leading ASCII whitespace and plus sign. Use
  the last valid request if all preceding requests were valid. Values
  larger than u64 saturate and give the same answer as exact arithmetic.
  A missing, negative or malformed amount or an unexpected operand
  yields status 1 with a diagnostic. Information flags can finish before
  the count is needed, including with damaged quota data.
* **Races.** Each child has its own affinity and holds its own samples.
  A child restricted to CPU 0 reports one while a second caller restricted
  to CPU 1 waits for output and subsequently reports two with `--all`.
  This assumes independent streams and a stable CPU topology during the
  sample. A snapshot need not describe a later hotplug event. The guest
  changes membership only for children and checks both quotas and the
  caller's membership afterward. Each quota file is pinned separately.
  Once a child is observed blocked in a write, tighten or relax the
  parent quota and run another child in the same leaf. The first child
  keeps its answer and the second observes the new quota. There is no
  atomic snapshot across files.
* **Faults.** Missing sysfs, malformed or truncated ranges, IDs above
  2,147,483,647 and reads over 65,536 bytes leave the installed count
  unknown. Reporting a made-up count could misconfigure a caller, so
  `--all` emits a diagnostic, no stdout and status 1. Ordinary queries
  still work. Tests use a private empty root and temporary file mounts
  in disposable guests. They verify restoration, workspace contents,
  diagnostics and a failed write to `/dev/full`. Missing procfs or an
  absent controller leaves the affinity count in effect. A hard error
  opening a quota, a malformed `cpu.max` or reads beyond 4,096 bytes
  invalidate the available count. The membership limit is 65,536 bytes.
  An unavailable count fails with status 1 and no stdout even when
  OpenMP specifies a minimum. This failure leaves `--all` independent.
  For counts, help and version, verify failed stdout, simultaneous
  sink failures, a closed or full nonblocking pipe and exact prefixes
  at regular file limits. Failed writes return 1. Lost diagnostics keep
  the failure status. These cases assume ignored SIGPIPE and SIGXFSZ
  when the corresponding write error is required.
* **Deadlocks.** The parser consumes one byte per step and never iterates
  through a numeric range. Each ancestor step removes at least one
  path byte. Scanning stops at the mount root or a failed sample.
  The pinned regular input and output require
  eventual service or error under fair scheduling. The tests confirm the
  blocked writer completes after draining and that its peer can finish
  first. Hold either stdout or stderr and close or drain it after the
  peer exits. Keep stdin open without sending data.

The [delivery model](../../proofs/ProcessorSample.tla) explores 1,398
states with two independently scheduled callers, one optional change
in the live count, two possible counts and an unavailable result.
Each caller writes a digit and LF in one or two steps or encounters
an error. A diagnostic can succeed or fail. Under weak fairness of each
caller's step, both terminate. Replacing a saved count with a later
observation violates prefix preservation. Disabling the error return
produces a deadlock. This model begins at selection of the count and
assumes eventual kernel service or failure.

The [compiled checks](../release-mir/README.md#processor-counts) cover
sample selection, interval arithmetic and output decisions. They assume
a stable sysfs mount with working descriptor reopening via procfs,
sufficient memory and eventual service or error on regular file reads. The quota checks assume a
stable unified mount at `/sys/fs/cgroup` with membership paths relative
to that root, no embedded line breaks and visible ancestors. Assume each
affinity call returns a valid mask and byte count or a Linux error,
finite inputs, the C locale and independently owned streams.
The four decisions pass
within these assumptions. Legacy controllers, nonstandard mounts,
hidden ancestors, migration, hotplug and changes during sampling are
outside the model. The controlled quota changes occur after sampling.

### Environment output

[The installed checks](printenv_cli.py) exercise `printenv` directly,
via `rustbox-env`, via `rustbox-primitives` and through both dispatchers.
Each of the four installations runs 117 cases per route. The
[review](printenv_cases.py) requires the three entry hashes, all 468
observations in order and the completion markers. The ten decisions
cover help, version, rejected options, listings and selections with LF
or NUL terminators, repeated names, missing names and option order.
All ten decisions apply to each of the four routes. Both dispatchers
still have open inventories.

At `f792f7dc`, requesting one 65,535-byte value 512 times with `-0`
buffered the whole 32 MiB answer. With a 24 MiB address-space limit the
process panicked with status 101, even when the first write should have
failed on `/dev/full`. The regular file stayed empty. One request worked.
Both failures occurred on every route in every installation. At
`ec249ce0`, [each loop](../../applets/primitives/ports/printenv.rs)
writes the complete current record before advancing. The same tests
compare every byte, including each NUL and final EOF, or require status
2 and the exact no-space diagnostic. They check for changes to unrelated
files, links, metadata and contents throughout.

* **Correctness.** The first operand ends option processing. A preceding
  `--` allows a flag as the first name. Listings preserve environment order.
  A named request compares the entire key byte for byte and emits the
  value for every occurrence, including empty values. An absent key or
  an operand containing `=` contributes no bytes and makes the final
  status 1. Other names still produce output. Successful complete requests
  return 0. The checks include option prefixes, bundles, conflicting
  requests for information, invalid arguments and non-UTF-8 bytes.
* **Races.** Each invocation reads its own immutable environment and
  uses a private record buffer. A second process with different values
  finishes while the first waits on a full pipe. The original process
  retains its own values when drained. This assumes independent output
  streams. It gives no atomicity for competing writers to one stream.
* **Faults.** A failed data or information write takes precedence over
  missing names. Status 2 survives diagnostic loss. File limits stop
  before, at and inside record boundaries and preserve the exact accepted
  prefix. Tests also close a waiting reader, deny a nonblocking write
  and reject both output streams. An entirely missing selection performs
  no data write.
* **Deadlocks.** The command never reads stdin. The environment and
  operand lists are finite. Each successful write drops the live
  record length to zero and advances the iterator. Each failed write
  leaves the loop. This requires fair scheduling and eventual service
  or failure of each output and diagnostic write, including eventual
  resolution of interruptions. An unserviced blocking pipe can wait
  indefinitely.

Rustbox uses LF listings for display. For example, with only `A=x y`
and `B=a=b`, the default listing emits `A='x y'` and `B='a=b'`.
GNU printenv 9.12 sent the values unquoted to a pipe. The Rustbox
contract keeps visible quoting for ambiguous values and a separate
lossless listing format with `-0`. The expected bytes are fixed
independently in the guest. All ten `QUOTING_STYLE` settings are exercised,
including literal output and empty values. An invalid style warns and
falls back to shell-escape. NUL listings and selected values bypass
the style lookup. The installed Output access mode leaves the terminal
flag clear. Pseudo-terminal checks cover listing, selection and NUL
output with kernel newline expansion disabled and unchanged settings.

The scope assumes successful startup, C locale, a stable well-formed
Linux environment with unique nonempty keys, space for parsed arguments,
the environment snapshot, the largest rendered record and formatting
scratch space, and the shared quoting and allocation contracts. The
bound covers live output bytes. It excludes spare vector capacity and
does not establish recovery from allocator exhaustion. Error returns
assume write failures are delivered to the process. Tests ignore
SIGPIPE or SIGXFSZ when checking the corresponding errno.

The [compiled checks](../release-mir/README.md#environment-output)
cover selection, both publication loops and error edges. The
[model](../../proofs/Printenv.tla) explores 1,184 states for three
requests of zero to three bytes each, where zero means absent. With
weak fairness it checks byte accounting, bounded pending output, final
status and eventual completion across partial writes and failures.
Deferring publication violates the bound. Removing error completion
produces a deadlock. The model abstracts byte contents and allocation.

### Directory and terminal observations

The [guest](context_cli.py) checks the following contracts on each full
and compact ARM64 and x86_64 installation at `71516f3d`. It invokes each
name directly, through `rustbox-fs` or `rustbox-env`, through
`rustbox-primitives`, and through both dispatchers. The [reader](context_cases.py)
checks the ordered cases and the digest of each entry against the installed
inventory. The 384 `pwd` and 332 `tty` results per installation include all
nonempty long option prefixes, attached argument errors, short and repeated
flags, help, version, invalid arguments, the option delimiter and POSIX order.
For both commands the first information event ends option processing.

| Applet | Correctness and status | Race contract | Fault contract | Progress contract |
| --- | --- | --- | --- | --- |
| `pwd` | Print the selected directory bytes and one newline. The last physical or logical flag wins. | The selected name identifies the process directory at observation time. Delivery can outlive that spelling. | Fall back to physical lookup on invalid or unavailable PWD. Return 1 for parse, physical lookup or output errors. | Finite argument and component scans, bounded buffer growth and serviced writes. |
| `tty` | Print the terminal name with a newline and return 0. Without a terminal print `not a tty` with a newline and return 1. Both silent flags suppress ordinary output. | Terminal observations belong to the calling process. No input consumption or terminal settings change. | Return 2 for usage errors, 3 for failed output and 4 for a failed probe or unavailable name on a terminal. Silent mode ignores name lookup failure. | A fixed sequence of descriptor queries with no input reads, followed by at most one result and one diagnostic attempt. |

The ten `pwd` rows per route cover the three common command paths and seven
directory behaviors. Default to physical unless POSIXLY_CORRECT selects
logical. Accept absolute PWD bytes only when there is no single or double
dot component and both followed metadata samples have identical device
and inode numbers. Preserve valid symlink, slash, leading-dot and non-UTF-8
spellings. Warn about ignored operands. A rename while that warning is
blocked forces a fresh lookup. A rename after entry into the result write
leaves the original reply intact and a peer sees the new path. Exercise
an unlinked working directory and lengths just below and at 256, 512,
1,024, 2,048 and 4,096 bytes. At 4,096 bytes Linux rejects the path because
the terminating NUL also needs space.

The nine `tty` rows per route cover the three common command paths, named and
nonterminal input, `--silent` (including `-s`), `--quiet`, failed name
lookup and failed terminal detection. Only ENOTTY from TIOCGWINSZ means
nonterminal input. At `c4c4f964` all 80 probes with injected EIO on
ordinary and silent queries returned 1. Require status 4 and no stdout,
including with a failed diagnostic sink. Suppress the diagnostic in
silent mode. Help and usage errors take precedence. Test a regular
file, a pipe held open without input and Linux pseudo-terminals.
A disposable root without procfs leaves the terminal
descriptor usable while name resolution fails. Check ordinary and silent
outcomes, including diagnostic loss. While one caller is in a blocked
write, require independent results from a nonterminal peer and a second
pseudo-terminal. Verify the resumed bytes against the original device.

Use procfs to observe entry into the blocked syscall. The guest checks
drain, close with SIGPIPE ignored, nonblocking refusal, full devices,
simultaneous output and diagnostic failure, and file size limits of zero
and one byte. A failed write must retain exactly the accepted prefix.
The [two-caller model](../../proofs/ContextRead.tla) checks 1,378 states,
one possible generation change, two fragments per result, one possible
interruption per caller and a serviced or failed sink. Under weak fairness
both callers finish. Resampling at delivery violates preservation and
withholding completion after an error deadlocks. The [compiled paths](../release-mir/README.md#directory-and-terminal-observations)
also check the branch decisions on both targets.

Assume C locale, finite arguments, successful initialization and allocation,
a cwd inside the process root, Linux device and inode identity within one
mount view, stable descriptors, ordinary devpts and returning kernel calls.
The cwd object stays fixed while its name can change. The logical lookup
assumes a coherent path walk and no mount replacement or inode reuse
between samples. The terminal binding stays fixed during acquisition.
Assume fair scheduling, independent output streams, finite interruptions
and eventual service or failure of writes. These decisions give no
guarantee of a still-current spelling at delivery or of atomic output on
shared sinks.

### Encoding pipes

At `1600d647` (production `e8e747e9`), `basenc --z85 -w0` held a complete
four-byte group until EOF or a 30,720-byte block. The Base64URL decoder
waited for EOF or 5,600 characters. A producer waiting for a reply before
sending more input could wait forever. The [regression](radix_cli.py)
observed both errors on each of four routes in all four installations.
All 32 observations had empty output while waiting and both replies
after EOF. At `f792f7dc` each complete group arrives before the next read.

At `338a341e`, strict Base32hex decoding treated `W` through `Z` as
standard Base32 digits. Z85 with `--ignore-garbage` rejected NUL even
though it is outside the alphabet. GNU 9.12 reproduced both behaviors.
At `44c7be76`, Base32hex accepts only `0-9A-V` as digits and recognizes
`=` separately as padding. Reject foreign digits in strict mode while
preserving complete bytes before the error. Z85 skips NUL with the
ignore flag. Strict mode still rejects it. Filtering cannot excuse
overflow or an incomplete final group.

The 104 alphabet cases per installation reproduced 40 Base32hex and
32 Z85 failures on each previous installation. All passed on the fix.
The cases cover four dispatch routes, padded and full blocks, the
alphabet boundary, every NUL insertion point in `Hello`, high bytes,
read boundaries, status, diagnostics, output prefixes and workspace
contents. The GNU comparison checks the corrected error prefix using
an unambiguous invalid byte and checks the filtered Z85 stream after
removing NUL. Guest tests use the original input and independent answers.

Run `python3 tests/qualification/radix_decoders.py` to check the Rust
decoder bodies independently of the CLI. For each alphabet, substitute
and insert every byte at each position in a sample word. Check every
two-part split, including empty reads at either end, in strict and
ignore modes. Include short tails and Base32 padding. Compare the
status and output prefix with unbounded arithmetic and canonical
Base32 re-encoding. Of 346,782 splits, the former code failed 1,120
Base32hex and 115 Z85 cases with overflow checks enabled. The fix
passed all splits with overflow checks both enabled and disabled.

For each installation, check 88 input schedules, 104 alphabet cases
and 142 additional vectors. Invoke `base32`, `base64` and all nine
`basenc` formats directly, through `rustbox-encode`, through
`rustbox-primitives` and through both.
The [evidence reader](radix_cases.py) requires the complete sequence and
the installed executable digest for each entry.

The separate `--codec-options` run adds 352 checks per installation.
For each route and format, open a regular output for append, retain
its inode via a hard link and replace the original name with new input.
Both encoding and decoding must reject the retained file without
changing it and accept the replacement with the output still open.
Check the exact appended bytes, inode and link counts, mode, owner and
the rest of the workspace. This controls name replacement before the
input opens. Changes during an input read remain outside the test.
Check option permutation, repeated wrap widths, combined flags, ignored
bytes, and diagnostics for an invalid width or excess operands before
opening a missing file. The first test expectation omitted the help
hint after an extra operand. Requiring the complete diagnostic passed
on the same binaries.

* **Correctness.** Compare exact bytes against independent arithmetic,
  Python codecs and known words. Include all byte values, empty input,
  named files, wrapping, multi-buffer input and ignored bytes. For Z85
  the bytes `86 4f d2 6f` yield `Hello`. URL text `-___` yields
  `fb ff ff`. Base58 converts the whole number and requires EOF.
* **Races.** A single writer owns each input pipe. Observe an empty
  pipe with FIONREAD and the child's next read on descriptor zero in
  procfs before sampling stdout and allowing more input. Check the
  workspace snapshot and terminal streams. This does not cover concurrent
  modification of named inputs or sharing output between writers.
* **Faults.** Require status 1, exact diagnostics and preserved input
  on malformed data and failed writes to a full device. Check the three
  possible short Z85 tails, numeric overflow, both foreign URL symbols,
  and the Base58 four MiB limit and first excess byte in both directions.
* **Progress.** Send one complete fixed-width group and split the next
  where possible. Verify the first and second replies independently,
  with no surplus at EOF. For Base58 require silence until EOF and check
  the final value. Assume finite input, one scheduled producer, ordinary
  allocation, finite interruptions, and a sink that drains or fails.
  The [pipe model](../../proofs/EncodingPipe.tla) explores 242 states
  for quantum sizes 1, 2, 3, 4, 5 and 8, two replies, arbitrary nonempty
  fragments and a successful or failing sink. Under weak fairness the
  model terminates. Waiting for EOF or failing to return after a write
  error each introduces a deadlock. Base58 is outside this model.

The [decoder model](../../proofs/RadixDecode.tla) explores 5,203 states.
Take two complete groups of valid digits and insert one foreign byte
before any digit in the second group, W for Base32hex or NUL for Z85.
Allow strict and filtered modes, every read partition, arbitrary positive
short writes and a read or sink failure at any service step. At each
step the published and queued lengths must account for exactly the
decodable prefix. A serviced, finite stream terminates under weak fairness.
Accepting W, rejecting filtered NUL or dropping the prefix violates an
invariant. Withholding completion after an I/O error causes a deadlock.
The model counts bytes. The independent tests check their values. It
assumes one owner per stream and excludes competing writers, malformed
padding, overflow and unbounded input.

A later malformed tail cannot retract bytes already delivered. Preserve
the prefix from complete groups regardless of the read boundary. GNU
9.12 may withhold that prefix. The [comparison](../basenc.rs) requires
GNU's error status and computes the prefix on aligned input, excluding
the final newline that successful Z85 completion would add. Each Linux
installation passed 744 direct and dispatcher comparisons plus 256
generated cases against recorded native GNU 9.12 results. The independent
guest vectors check the chosen behavior without relying on that reference.

The [compiled paths](../release-mir/README.md#encoding-pipes) and these
observations support partial reviews. All four decisions remain open.
The bit-level transforms, all padding and option interactions, read
and close failures, and interference on shared files and streams still
need evidence.

### Repeated output

The seven scoped `yes` operations cover help, version, invalid options,
the default line, operand lines, literal operands following `--` and
option order under POSIXLY_CORRECT. The [guest](yes_cli.py) checks 264
results per installation, invoking the applet directly, through
`rustbox-text`, through `rustbox-primitives` and through both dispatchers.
On every route check backpressure on help, version and invalid argument
diagnostics. Write errors must identify the invoked applet as `yes`.

* **Correctness.** No operands produce repeated `y` lines. One empty
  operand produces empty lines. Join the original bytes with one space
  between arguments, preserve embedded newlines and non-UTF-8 bytes
  and append a newline. Compare exact prefixes at 0, 1, 8,192 and
  16,387 bytes for 13 argument sets. These include line lengths
  immediately below, at and above 4,096 and 8,192 bytes. Exercise all
  nonempty long information flag prefixes and reject attached values.
* **Races.** Observe one writer blocked on a full pipe through procfs.
  Run a peer with separate streams and a full device. Its failure must
  leave the stalled writer's output unchanged. On resumption, verify
  the pipe filler and the next 20,003 bytes in sequence.
* **Faults.** Require status 1 and the appropriate diagnostic after a
  file size limit, full device, full nonblocking pipe or disconnected
  reader with SIGPIPE ignored. With the default disposition, require
  SIGPIPE termination. Check both streams failing together and the
  finite information and error paths under output pressure.
* **Progress.** A successful iteration adds a nonempty buffer. The
  [compiled proof](../release-mir/README.md#repeated-output) shows growth
  and the prefix property for any finite number of complete writes and
  any final accepted prefix. A failed write exits after one diagnostic
  attempt. Successful streaming continues until an external stop or
  failed write.

Assume finite Linux arguments, successful initialization, normal allocation,
C locale, independent streams, fair scheduling and serviced writes with
finite interruptions. The controlled closure schedules and the
[writer model](../../proofs/WriterProgress.tla) apply to individual
writes. A reader that holds the pipe open indefinitely without draining
can block a writer. No output ordering between writers sharing a sink
is claimed.

### File synchronization

The eight scoped `sync` operations pass on both architectures and profiles.
[Guest cases](sync_cli.py) check 130 results per installation. Each check
includes status, both streams and a workspace snapshot. The contract is
to request the correct Linux operation and report the kernel's result.
It cannot certify device durability or a coherent snapshot of concurrent
writes.

| Operation | Expected behavior |
| --- | --- |
| `--help` | Print usage and exit successfully on a working sink |
| `--version` | Print the version and authors under the same conditions |
| Invalid arguments | Reject unknown flags, attached arguments, conflicting modes and data mode without a file |
| No operands or flags | One global sync |
| `-f`, `--file-system` without files | One global sync |
| Files without a mode | One fsync per acquired descriptor |
| `-d`, `--data` with files | One fdatasync per acquired descriptor |
| `-f`, `--file-system` with files | One syncfs per acquired descriptor |

* **Correctness.** Check every nonempty long flag prefix, short bundles,
  repeated and interspersed options, `--`, a literal dash, option precedence
  and POSIXLY_CORRECT. Exercise all four invocation routes with stdin open
  and idle. In a four-by-four matrix, return EIO for just one flush syscall.
  Only the selected syscall should cause failure. Match the independent
  number table with the [compiled selection](../release-mir/SyncPath.lean.in).
  Success returns zero. Refusal or failed output returns one.
* **Races.** The lookup follows symlinks and pins each object independently.
  Require a regular file or directory. Reopen the pin through procfs without
  blocking, falling back to write-only access. In the guest, hold a failed
  batch in its first diagnostic write. Check that only descriptors 0 through
  2 remain. Replace a later operand and create a formerly missing name.
  The old diagnostics must survive, and the peer's changes must remain.
  [FlushBatch](../../proofs/FlushBatch.tla) explores 508 states for two
  operands and a peer that can replace each once, including between
  capture and reopen. Its controls detect reopening by name, holding
  descriptors while reporting and blocking when the reader closes.
* **Faults.** Check nonexistent files, dangling links, a FIFO, repeated
  names, permission refusal, descriptor exhaustion, flush and close
  failures. The original error takes priority over a failed fallback or
  close. Report per-operand errors in input order even after success on
  a later file. The global EIO diagnostic is the raw `sync: Linux errno 5`
  without a trailing newline. Close injection rejects the call before
  Linux executes it. Process exit releases any remaining descriptor in
  that test. Partial or failed diagnostics cannot restore success.
* **Progress.** Check that a peer completes during the stalled write, then
  drain or close the reader. Exercise partial writes, a full device and a
  nonblocking pipe as well. The option and result iterators advance on
  finite inputs. A failed reopen has at most one fallback. The model
  assumes weak fairness, eventual reader service or closure, and returning
  kernel operations. No caller waits for a peer while holding a user lock.

Assume successful startup and policy setup, normal allocation, the C
locale, finite arguments, independent streams, ordinary Linux files and
directories, trusted procfs, stable mounts and functioning descriptor
and kernel APIs. The model abstracts O_PATH cleanup, assumes release on
ordinary close and treats acquisition and flush errors as returned
results. It does not cover a hung device, network mount, or filesystem
service. The release projection and guest checks are described under
[compiled synchronization](../release-mir/README.md#file-synchronization).

### Compression decoding

The [offline guest](compression_cli.py) runs each spelling directly and
through both `rustbox-archive` and `rustbox-compress`. Each route has a
separate decode and test row. The eleven non-display spellings also have
a named publication row per route. The [review](compression_cases.py)
checks the executable name and SHA-256 for each entry, the architecture,
profile, exact ordered case labels and totals. Each installation passed
1,191 cases, for 4,764 additional observations across the four installations.

| Format | Explicit decode | Implicit decode | Implicit stdout and decode | Default named input |
| --- | --- | --- | --- | --- |
| gzip | gzip | gunzip | zcat | Remove after commit |
| bzip2 | bzip2 | bunzip2 | bzcat | Remove after commit |
| XZ | xz | unxz | xzcat | Remove after commit |
| LZ4 | lz4, lz4c | unlz4 | lz4cat | Keep |
| Zstandard | zstd | unzstd | zstdcat | Keep |

* **Correctness.** Compare against nine literal bytes containing NUL,
  a non-UTF-8 byte and a newline. Python gzip, bz2 and lzma supply the
  first three frames. LZ4 and Zstandard use stored blocks constructed
  independently of Rustbox. Check stdin, a named input, the option
  delimiter, silent verification with one or two operands, `--test`
  overriding `--compress`, and item limits of zero, eight and nine bytes.
  The status for exceeding an item limit is 2 for the three bzip2 names
  and 1 elsewhere. No prefix may escape for these short frames.
  Check both retention flag orders, forced replacement, mode 0640,
  whole-second mtime and survival of the old open file and hard link.
* **Races.** Hold the decoder in Linux write on a full pipe, observed
  through procfs. A peer verifies the same immutable file. For named
  output, observe the first writer reading stdin with its private
  mode-0600 stage acquired. A second writer publishes an empty stream.
  Feed the first writer the nonempty frame. Require EEXIST, the peer's
  inode and bytes unchanged and both temporary names gone.
* **Faults.** Match status, exact bytes, diagnostics and directory state
  on truncation, conflicting outputs, a multiply linked source requested
  for removal, a full sink and a one-byte file size limit. Ignore SIGXFSZ
  for that limit. An exiting reader terminates the blocked writer by
  default SIGPIPE. With SIGPIPE ignored, require status 1 and EPIPE.
  Failed staged writes and malformed frames must preserve the source,
  target and existing alias. Snapshots exclude atime and ctime.
* **Progress.** The peer must finish before the parent drains or closes
  the pipe. The late writer must exit after the input resumes. Assume
  fair scheduling, finite inputs, returning filesystem operations,
  writable diagnostic streams and eventual external service or closure
  of blocked descriptors. The write proofs require serviced replies.
  The 256-slot search bound covers retirement attempts. It cannot bound
  the time spent in a syscall or the codec.

The [argument proof](../release-mir/CompressionArgs.lean.in) checks all
16 defaults, common flag targets and test override. The [job proof](../release-mir/CompressionJob.lean.in)
uses compiled staging outcomes. For two private stages and an atomic
no-replace rename, a losing commit requests cleanup and cannot retire
the input. Assume distinct, stable parent directories or a shared stable
parent, exclusive ownership of each acquired temporary name, normal
allocation and successful cleanup. The proof covers selected decisions.
General codec and dispatcher behavior,
dictionaries, filters, large streams, replacement of a private name,
failed cleanup and remaining option combinations stay open. These
checks do not explain the historical compression timeout.

### Compression workers

The [worker guest](codec_workers.py) tests the 16 spellings and both
multicall routes in the decoding table above. The six encoders use
their normal compression defaults. Other commands use `--compress`,
including the display aliases. Each installation passed 177 checks,
including 48 successes, 48 invalid counts, 48 refusals on stdout and
33 refusals on named outputs. The four installations produced 192
pairs of frames.

* **Correctness.** Supply 1 MiB of A bytes followed by six distinct
  bytes as the final chunk. Request two workers. The [review](compression_cases.py)
  decodes each captured frame separately, requires both exact byte
  sequences in order and rejects extra output. It uses Python zlib,
  bz2 and lzma, plus `lz4 -q -dc` and `zstd -q -dc`. For these fixed
  LZ4 and Zstandard inputs the magic occurs only at the two frame
  starts. The recorded host used Python 3.9.6, LZ4 1.11.1 and
  Zstandard 1.5.7.
* **Races.** One native worker processes the first frame and the caller
  handles the second. The [compiled checks](../release-mir/WorkerPath.lean.in)
  cover transfer, collection in handle order, a local result appended
  last and the acknowledged prefix of frames. They assume owned inputs,
  correct pthread contracts and initialized codec results.
* **Faults.** Run under a dedicated unprivileged UID in the disposable
  guest. Limit the account to one task after dropping privileges. Require
  the compression worker diagnostic with EAGAIN and status 1, empty
  stdout and an unchanged workspace. With `--rm -f -o dst`, require
  the original source, target and hard link and no leftover stage.
  The independent invalid-count test uses `-T9`. Successful jobs use
  the same UID without the one-task limit.
* **Progress.** [CodecBatch](../../proofs/CodecBatch.tla) explores
  110 states of one batch with two possible native workers and a local
  frame. It includes refusal before the first or second creation,
  either completion order, join and encode errors and failed writes.
  Every started handle must be collected before termination. An error
  leaves the old output intact. Only a fully ordered stage may commit.
  TLC rejects skipping joins on creation failure, reversed emission
  and blocking after collection on error. The model assumes weak
  fairness, private staging, returning joins and finite codec and sink
  operations. It abstracts cleanup and assumes atomic commit.

The observed denial covers the first creation. The second refusal is
modeled only. General batch counts, worker termination inside a codec,
failed cleanup, allocation failure and arbitrary schedules stay open.
The independent decodes do not prove correctness for other bitstreams.

### Branch input

The archived alternate `sed` test for an undefined label starts
`sed bnope`, writes one byte and expects a nonzero exit. The helper
panics if the write fails. In one compact x86_64 run the helper got
EPIPE before it could check the child status. This is possible when
`sed` rejects the script and closes its read end before the producer
writes. Preserve the historical result and test both orders directly.

The sweep runs `python3 /effects.py /full/usr/bin --sed-branch-input`
and repeats with `/compact/usr/bin` in a separate two-CPU guest per
architecture. For each of `b`, `t` and `T`, first preload one byte and
leave the writer open. Require the byte to remain queued through exit.
Then delay the first write until exit with no other reader. Require
EPIPE in the producer. In both schedules the child must return 4 with
one missing-label diagnostic on stderr, no stdout and an unchanged
workspace. With a matching label, check the resulting line, empty
stderr and status zero. All nine cases passed per installation at
`e8e747e9`. The four dimensions stay open, including diagnostic failure,
other input modes and arbitrary scheduling. See the
[compiled branch checks](../release-mir/README.md#sed-branch-input).

### Help and version replays

Run both campaigns in disposable guests with fresh output directories.
Use the same staged installations, packages, guest roots and sweep results
as above.

```sh
python3 tests/qualification/versions.py "$stage" "$packages" "$guests" "$versions"
python3 tests/qualification/version_cases.py "$versions" "$out" "$stage"
python3 tests/qualification/help_replay.py "$stage" "$packages" "$guests" "$help"
python3 tests/qualification/help_cases.py "$help" "$out" "$stage"
```

The counts below refer to `/usr/bin`. Each installation has another 21
[links](help_replay.py) in the root, `/bin` and `/sbin`. Nineteen repeat
an existing name. Both `/init` and `/sbin/init` use the additional basename
`init`. Run them outside PID 1 and compare them with `rust-init`. For
the others, compare with the same basename in `/usr/bin`. Require the
exact set of links and the same executable at each destination.

The 331 full and 330 compact paths per architecture give 1,322 paths
in all. The additional links contribute 84 help replays and 40 version
replays on the applicable links. Each runs the four paired schedules
and the one-byte limit. The readers compare each `ALIAS` log entry with
its ordinary result, including executable and output hashes. Missing,
extra or changed entries invalidate the report. The controls remove,
duplicate and alter every recorded boot path separately. The links add no
independent operation passes. PID 1 behavior remains a separate review.

The [version checks](versions.py) follow the 79 names that print the
literal option `--version` in response to `--help`. Also follow all eight
names that reach the version check in `rust-init` before helper dispatch,
including `agetty`, `getty`, `crontab`, `udhcpc`, `logger`, `syslogd` and
`klogd`. Check another 70 names that accept the shared parser's version
flag without listing it. Other unlisted operations may exist. Check the banner format
and cross-installation byte agreement, including the separate formats
for `getopt`, pkgconf and ACL and attribute tools. The author list is
not independently verified. Require the normal
status (one for `false`, zero otherwise), then the selected failure code
(1, 2, 3 or 125) and exact stderr bytes for each injected error. The
`rust-init` routes report a failed version write with status 1 and empty
stderr. The four installations passed 628 cases with 2,512 paired
schedules and 628 one-byte limits. The checker rejected 214 damaged reports.

**Standalone `--version` on the eight init routes.** Run outside PID 1
with valid startup arguments and stable, usable standard descriptors.
The [entry proof](../release-mir/Output.lean.in) selects this case
before helper dispatch. Require status 0, exactly `rust-init 1.0.2`
followed by LF on stdout, empty stderr and an unchanged workspace.
When one caller stalls or fails, the peer on its own output must still
deliver the full banner. The failed caller must return 1 with empty
stderr and preserve only the prefix accepted by its sink. Assume fair
scheduling, finite interruptions and service or failure of each write.
The fixed banner and the checked write bound give a finite path under
those assumptions. Helper operations and PID 1 remain open.

At `f386945e` the guest checked the banner but the reader accepted a
substituted output hash when all four logs agreed. That reproduced for
each of the eight names. At `69713950`, the reader checks the expected
length and SHA-256 for the banner and compares each guest executable
digest to the installed inventory. The permanent controls substitute a
consistent earlier banner on each route and alter a provider digest on
each architecture.

The [help checks](help_replay.py) reconcile all 1,238 statuses, streams
and output hashes with the sweep, including the original `m4` path.
The four silent `test --help` calls evaluate a nonempty operand. For the
remaining 1,234 calls, check an unaffected peer while the other writer
faces a full sink, a broken pipe in either release order or a nonblocking
full pipe. Check one-byte prefixes separately. This gives 4,936 paired
schedules and 1,234 prefix checks. Require an unchanged working directory
and match executable hashes before accepting either report. These checks
cannot establish the accuracy of help text or general progress.

At `fd3cc487`, the report reader accepted a different nonzero exit
code after a one-byte write for 285 of 292 stdout writers when the
same substitution appeared on every installation of that name.
The [reader](help_replay.py) now checks the normal stream and status
and all five failure statuses independently of cross-target agreement.
For stdout, use the [version failure codes](versions.py) where applicable,
2 for `awk`, `gawk`, `grep`, `egrep`, `fgrep` and `sort`, and 1 otherwise.
Commands rejecting the option on stderr retain their status, including
3 for `jq`. The [controls](help_cases.py) substitute a wrong result
for each of 310 names in turn, including a spurious write result for
silent `test`. All 656 damaged reports were rejected.

**Direct help and version through the shared option parser.** The 70 names in
[`info_names`](help_replay.py) include `cal` and `ncal` sharing one
message and `less` and `more` sharing another. Invoke each name with
exactly `--help` and then with `--version`. Require its complete usage
or `Rustbox 0.1.0` followed by LF on stdout, status 0 and empty stderr. Each of the five write faults must return 1 with exactly
`write: Linux errno N` and LF on stderr. Expect 28, 32, 32, 11 and 27
in the order described above. Only the file limit case retains one
byte. All 560 normal calls and 2,800 fault cases passed at `4f1c1a91`.

At `b7b09453` the replay reader alone accepted all 70 substituted
message digests when every installation agreed. The separate comparison
with the sweep could still detect disagreement. At `b8488357` the
reader checks the digest of sorted lines containing the installed name,
a space, the lowercase SHA-256 of the complete message and LF. It rejects
all 70 substitutions. The operation review separately checks the same
bytes in the sweep and the [compiled callers](../release-mir/option_steps.py).

All 68 handlers have the same projected return decisions. The
[proof](../release-mir/OptionSteps.lean.in) checks selection of the exact
help and version keys, delivery and return before ordinary processing.
It rejects a version request redirected to help, a suppressed write
failure and a fallthrough after printing.
Assume the [lexical parser](#lexical-paths) iterator and byte operations,
successful allocation and startup, faithful descriptor replies,
independent streams, fair scheduling and eventual I/O service.
These contracts cover delivery of the reviewed message. Other options,
dispatcher invocations and the operations described in that message
need their own evidence.

**Init help and argument rejection outside PID 1.** Use the same scheduling
and descriptor assumptions as for version output. Require finite valid
arguments, successful allocation, independent sinks and returning startup
calls. The seven helpers select their normal setup modes. Given successful
setup, `--help` must print the [expected bytes](help_replay.py) on stdout
and return 0 with empty stderr. A failed write leaves only the accepted
prefix, requests the invoked name followed by `: write: Linux errno N`
and LF on stderr and exits 1. The proof also checks that a setup error
bypasses help. The guest checks inject write errors after setup.

For `rust-init`, `--help`, `-h` and `help` require the complete usage on
stderr for success. An empty command line prints the same text and exits 1.
The single word `unknown` and each of the three help spellings or
`--version` followed by `extra` must give the exact invalid-command
diagnostic and exit 1. A failed stderr write leaves a prefix and status
1 in all cases. Require empty stdout and an unchanged working directory.
The [release paths](../release-mir/init_usage.py) have no administrative
action or shared wait before return or exit on these inputs. The checked
write bounds apply separately to each serviced stream. PID 1, other
argument combinations and helper actions remain open.

At `f594d01b`, changing the one-byte failure status from 1 to 2 on
all four installations passed the checker for each helper in turn.
At `8d99d641` the checker rejects all seven substitutions. The 27 damaged
reports also exercise missing observations, wrong binaries and silent
failures. The eight extra invocations add 32 calls, 128 paired schedules
and 32 prefix checks to the all-name replay.

At `d9644a94` the help checker rejected 12 damaged reports and exited
nonzero for `rust-init` on all four installations. It returned zero after
losing required help on stderr. The same five failures occurred for each
of `--help`, `-h` and `help`. The other 16 stderr writers retained their
original rejection statuses.

At `1176bd2e` all three spellings write the same bytes and return 1
on incomplete output. Calling without arguments still fails on either
write outcome. The aliases and missing argument add 12 calls, 48 paired
schedules and 12 prefix checks beyond the all-name replay. The checker
rejected 16 damaged reports, including silent failures. See the
[write and exit proofs](../release-mir/README.md#from-output-requests-to-process-status).
The installed PID 1 event checks passed in all four guests. Per target,
the test builds passed 63 init, six ABI and two core unit tests, plus
18 integration tests for accounts, conditions and ordering.

### Entry and identity commands

The [guest checks](standard_cli.py) exercise `link`, `unlink`, `arch`,
`uname` and `whoami` directly, through the relevant family dispatcher,
through `rustbox-primitives` and through both dispatchers. Hold stdin
open with no data. Check the full help and version bytes, precedence,
literal operands and POSIXLY_CORRECT. Test every nonempty long option
prefix, ambiguity, unexpected attached arguments, and invalid long and
short options. There are 226 option cases for `uname` and 24 each for the
other commands. Replay 31 output or diagnostic cases with a blocked peer,
both pipe release orders, a full nonblocking pipe and a one-byte limit.

Compare `arch` to the machine field of the guest's uname syscall. For
`uname`, check all 256 subsets of the eight fields, passing each selection
in reverse order. Check the two all-field formats, repeated fields,
`--sysname`, `--release` and the last choice of labels. Unknown fields
are explicit when selected individually and omitted under either all
option. Test `whoami` with a known effective UID and an unmapped UID.

For the two entry commands compare the complete tree with one independent
kernel operation for a non-UTF-8 name, a symlink and a hard link with
option-like names. Repeat on every route. Block the error message after
EEXIST or ENOENT, then change the entry so the same request would now
succeed. Verify the peer's state survives both draining and closing the
pipe. The tests also check 31 ordinary link and unlink observations per
installation against the compiled request traces.

| Applet | Passed | Partial | Ordinary results |
| --- | ---: | ---: | --- |
| `link` | 7 | 0 | Create one hard link to the entry, preserving symlinks. Report the original parent lookup error. |
| `unlink` | 7 | 0 | Remove one entry. Preserve other links, referents and refused entries. |
| `arch` | 4 | 0 | Write the machine field and newline. |
| `uname` | 18 | 0 | Print the requested fields in system order. |
| `whoami` | 5 | 0 | Print the first account matching the effective UID or fail lookup. |

Each name has separate help, version and invalid-argument decisions.
Success returns zero. A refused operation, invalid arguments, lookup
failure or failed stdout returns one. Diagnostic failure preserves that
status. A failed write may leave an accepted prefix on either stream.
The [compiled checks](../release-mir/README.md#standard-flags-entry-commands-and-identity-queries)
include the refusal and progress paths.

Assume successful startup and policy setup, the C locale, valid finite
arguments, adequate memory, independent stable streams, fair scheduling,
returning calls, finitely many interruptions and readers that drain or
report failure. Assume valid Linux system fields and a stable, finite
local passwd database with correctly parsed records. Assume pinned parent
directories stay in place, directory-entry operations are atomic, and
the kernel and Rust library meet their contracts. The entry race scope
is the [two-caller model](../../proofs/EntryRace.tla) and the [directory
operand model](../../proofs/DirectoryOperand.tla). No progress is claimed
for stalled external services. Concurrent account rewrites, shared output
sinks, changing mount topology and durability are outside the review.

At `2016658a`, `link missing/item new` and `link src missing/new` reported
permission denial for a missing parent. Using a regular file as either
parent gave the same wrong answer. The destination errors also affected
`ln -T` and `ln -sT`. Nine of 15 [cases](standard_cli.py) failed on each
installation. Require ENOENT for a missing component and ENOTDIR for a
regular file used as a directory. Verify status, both streams and the
whole tree. A symbolic link may hold either unresolved source verbatim.
Hard linking a directory must fail, whether rejected by the access policy
or by the filesystem. Create a missing parent during a blocked diagnostic
and require no retry after draining or closing the pipe. All 15 cases
passed on each installation at `d9644a94`.

The [compiled checks](../release-mir/README.md#directory-resolution)
verify the error choice after grant lookup for link jobs.

### Staged outputs

Run [the focused checks](standard_cli.py) with
`python3 /effects.py /full/usr/bin --copy-parents` in the disposable
guest. Repeat with `/compact/usr/bin` on both architectures. At
`1176bd2e` ten of 28 cases per installation failed. Missing destination
parents produced misleading errors in `cp`, `mv`, `install` and
`ginstall`. Both install names also misreported a non-directory parent.
At `81627c36` all 28 pass. Require the offending operand, the actual
lookup error, failure status and no staging name. For each command,
wait until it blocks writing a diagnostic, create the missing parent
and a peer's destination, then drain or close the pipe. Both schedules
preserve the source and peer state.

Use `--stage-pairs` for 34 more checks per installation. Exercise
descriptor exhaustion while opening and duplicating the parent, raw
operand bytes, repeated separators, absolute paths, symlink parents,
directory targets, same-directory moves and leading directory creation.
After a `cp -i` or `mv -i` prompt, rename the directory and put a peer
file at the old name. Acceptance and refusal must leave the peer alone.
The 28 and 34 cases are included in the direct checks. The
[release proof](../release-mir/README.md#staged-destination-preparation)
covers the decisions through preparation. Later filesystem changes,
unresponsive peers and arbitrary failures remain open.

The following 24 cases are also included in the direct checks. Each
installation at `3f360138` passes all 24. On failure require status 1,
empty stdout, the requested operand and correct errno on stderr, no
private name in the diagnostic and no residual staging file. Check
source and destination inode numbers, links, metadata and contents.
Creating and removing a sibling can update the directory timestamp.

| Focused run | Expected failure | Failed cases at `81627c36` per installation |
| --- | --- | ---: |
| `--stage-open` | Nine descriptor slots, EMFILE | 3 of 4 |
| `--stage-clone` | `cp --reflink=always` on an initramfs without reflinks | 4 of 4 |
| `--stage-write` | One-byte file limit, SIGXFSZ ignored, EFBIG | 16 of 16 |

The open diagnostic named a temporary file in `cp`, `install` and
`ginstall`. The `mv` case failed earlier and named both operands.
The clone and write cases exercise new, existing, hard-linked and
non-UTF-8 destinations. For `mv` use a regular file in a private
directory on devtmpfs as the source and check that the filesystems
differ. This forces the copy path independently of the same-filesystem
cases below. The [compiled checks](../release-mir/README.md#copy-error-destinations)
follow the two names and close attempts.

The direct checks also include `--stage-peer`. Block stderr at the
write error, verify a single byte in the private file and atomically
replace the final name. Drain or close the pipe. Both schedules must
preserve the source, the old file through its other hard link and the
peer's replacement. Require the staging file to disappear. At `81627c36`
the four drained messages named the temporary file. All eight cases
pass at `3f360138` per installation.

### Metadata failures

In the disposable guest, run `python3 /effects.py /full/usr/bin` with
each option below and repeat for `/compact/usr/bin`. Both targets
produced the same failure counts per installation.

| Option | Checks | `f67781bd` | `f064c4f6` | `e8e747e9` |
| --- | ---: | ---: | ---: | ---: |
| `--move-metadata-fault` | 10 | 7 | 0 | 0 |
| `--move-metadata-permissions` | 12 | 3 | 0 | 0 |
| `--move-metadata-peer` | 4 | 2 | 0 | 0 |

The first row runs in the direct sweep. The other two run separately.
In the first six cases and all 12 permission cases restrict one guest
child to return EIO on `utimensat`, `fchown` or `fchmod`. For a new
file, a hard-linked existing file and an existing file in a subdirectory,
require failure, no stdout and a single diagnostic naming the requested
destination. Check source identity, data and both source links, the old
destination and the absence of temporary files. Run `cp --preserve`
with the selected attribute and force a cross-device copy for `mv`.
The previous `mv` continued after timestamp and ownership errors. Mode
errors already stopped publication. All `cp` controls passed both builds.

The other four direct cases now inject EIO on the timestamp request
for a live or dangling symlink. Require failure without changing the source
or an existing destination. The independent [success tests](#symlink-metadata)
still require a complete copy. The [compiled checks](../release-mir/README.md#move-metadata-errors)
cover selected decisions from the metadata error through cleanup.

For the peer cases block the diagnostic after a timestamp error. Require
the entire new file to be present under its staging name. Replace the
destination, then drain or close stderr. Both `mv` schedules used to
report success and lose the peer replacement. Now both commands retain
the source, peer replacement and old destination through its other hard
link. Both return 1 without leaking the staging file.

[StageFailure](../../proofs/StageFailure.tla) covers one failing writer,
one replacement and one reader, starting with an absent or existing
destination. TLC explored 184 states for open, clone, write, close and
timestamp failures. The peer may publish at any step. Assume weak
fairness, returning close calls, a private sibling, successful cleanup
and a reader that drains or disconnects. Removing the peer destination,
reporting a private name and publishing after the timestamp failure each
violated preservation. Refusing to return on disconnect deadlocked.
Failed cleanup and a reader that never responds remain open.

### Move identity

A successful rename preserves the inode, including its other links.
Pass each option below to `python3 /effects.py /full/usr/bin` inside
the disposable guest. Repeat with `/compact/usr/bin`. The table gives
failures per installation on both architectures and profiles. A dash
means this campaign did not run that option on the older build.

| Guest option | Cases | `3f360138` | `802e23f7` | `15d4529a` | `83b729d7` | `f67781bd` | `f064c4f6` | `e8e747e9` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `--move-identity` | 12 | 8 | 0 | 0 | 0 | 0 | 0 | 0 |
| `--move-entries` | 8 | 6 | 0 | 0 | 0 | 0 | 0 | 0 |
| `--move-rebind` | 6 | 3 | 0 | 0 | 0 | 0 | 0 | 0 |
| `--move-batches` | 5 | 5 | 5 | 1 | 0 | 0 | 0 | 0 |
| `--move-exchange` | 6 | — | 4 | 0 | 0 | 0 | 0 | 0 |
| `--move-mixed` | 4 | — | 4 | 4 | 0 | 0 | 0 | 0 |
| `--move-peers` | 8 | — | 8 | 0 | 0 | 0 | 0 | 0 |
| `--move-mixed-limits` | 6 | — | — | 6 | 4 | 0 | 0 | 0 |
| `--move-mixed-rebind` | 6 | — | — | 3 | 0 | 0 | 0 | 0 |
| `--move-tree-batch` | 10 | — | — | — | 7 | 2 | 2 | 0 |
| `--copy-link-metadata` | 6 | — | — | — | 6 | 6 | 6 | 0 |
| `--transfer-policy` | 11 | — | — | — | — | — | 7 | 0 |
| `--copy-link-attributes` | 16 | — | — | — | — | — | 14 | 0 |

The direct sweep includes 96 cases from this table. Run the eight
`--move-peers` schedules separately.

The first six identity cases failed at `1176bd2e`. The expanded
identity tests also failed eight times at `81627c36`. Check relative,
absolute, symlink-parent and `-t` destinations. For `-v` and `--no-copy`
first perform and reverse a kernel rename within a directory, up, down
and between siblings. Moving down or across used to report a copy
and lose the hard link, or report a cross-device error with `--no-copy`.
The entry cases check a FIFO, links to a file, directory and missing
target, a backup and two regular sources. The last two controls use
a distinct filesystem. Require a real copy and source removal, or a
diagnostic and unchanged state with `--no-copy`. Check both streams,
status and the resulting entries.

For `--move-rebind`, keep hard links to both entries. Wait for the
overwrite prompt, move the source parent, destination parent or both
aside and put peer files at the original paths. Acceptance must move
the original inode between the pinned directories, keeping the old
destination through its other link. Refusal must preserve everything.
Check both link counts, bytes, metadata, streams and status. All three
acceptance cases used to lose the source link. The six cases now run
in the direct sweep.

`--move-batches` checks an empty tree, a tree with a child, an exchange,
two files from different mounts and a file alongside a tree on one
mount. For each incoming directory the target parent's link count must
increase by one. The early test incorrectly held it constant. The table
uses the corrected expectation on the previous and current builds.

`--move-exchange` checks regular entries, a dangling symlink, two trees
and a file exchanged with a directory. Both original identities must
survive, including the old hard links, the child inode and the change
in the parent link count. Require unchanged entries for a missing target
and for an exchange across filesystems.

[Linux Landlock](https://docs.kernel.org/userspace-api/landlock.html)
can return `EXDEV` when a rename would give the moved object additional
access. That error alone cannot establish that the mounts differ.
The [compiled checks](../release-mir/README.md#move-parent-mounts)
cover the selected rights and rename flags. When all parent mount IDs
match, an ordinary move permits creation of the required entry types
at the destination. A moving tree carries the corresponding rights on
its pinned directory. Exchange requires both parents to accept an
incoming entry and uses only the exchange flag. Assume stable pinned
objects and file types, a kernel that reports mount IDs, local atomic
rename semantics, returning calls and serviced output.

**Overlapping exchanges.** In `--move-peers`, hold each of two successful
exchanges in the verbose write to its own full pipe. Verify the swapped
inodes after the first and the restored pair after the second. Replace
the destination parent with a peer tree. Release the pipes in each
order, closing one reader. The drained command must exit successfully
with the exact verbose line. Require SIGPIPE with the default disposition
and status 1 with a broken-pipe diagnostic when SIGPIPE is ignored.
Neither outcome may undo a committed exchange or change the peer.
At `802e23f7` the first exchange failed before reaching the write.

[MoveExchange](../../proofs/MoveExchange.tla) explores 242 states for
two callers, two pinned parents, one replacement, and returning
exchange or refusal. Each reader drains or closes. TLC checks the
parity of successful swaps, preservation of the replacement, status
and eventual exit under weak fairness. Splitting a swap into a partial
update, redirecting a call and rolling back after output failure each
violate preservation. Waiting forever on a closed pipe deadlocks.
This bound excludes unresponsive peers and changes to individual
leaf entries by other callers.

**Regular files across mounts.** At `15d4529a` one failing batch case
and four `--move-mixed` cases showed that a foreign source could force
an unrelated local file through the copy path. Test both operand orders
and keep a second link to the local inode. The verbose case must report
a rename for the local source and a copy for the foreign source in order.
With `--no-copy`, refuse only the foreign source and preserve it. In
both cases the local inode must reach its destination.

At `83b729d7` the mount scan starts with the pinned target directory.
For a mixed batch, the [move policy](../release-mir/README.md#move-parent-mounts)
matches the destination's file access bits on each pinned local regular
inode. A writable open during a move requires exclusive creation. Assume
the move starts with no writable data descriptors for those inodes.
The five cases now pass and are required by the direct sweep.

**Parent replacement in a mixed batch.** In `--move-mixed-rebind`,
ask about the local overwrite first. Replace the source parent, target
parent or both while blocked on the answer. Put peer entries at the
original paths, including the intended foreign copy name when replacing
the destination parent. Accepting must transfer the original inode and
preserve both other hard links. Declining must preserve the local entries.
Either answer must copy the foreign input into the pinned target directory,
remove its original and leave the peer entries intact. Check the prompt,
status, both streams and the directory snapshot. All three acceptances
lost the source link at `15d4529a`. All six schedules now pass.

[MoveBatch](../../proofs/MoveBatch.tla) explores 112 states with one
local and one foreign regular file, distinct destination names, both
processing orders and at most one replacement of each parent. TLC checks
local identity, peer preservation, no loss of the foreign source on
failure and eventual exit under weak fairness. It assumes a returning
copy, an answered prompt, atomic local rename and returning diagnostics.
Copying the local file, redirecting to a replacement and dropping a
failed source each violate the invariant. Withholding completion after
a failed write deadlocks. This model omits leaf replacements, failed
cleanup and directory moves.

**Write failure and directory identity.** In the first case
of each order in `--move-mixed-limits`, cap file size at one byte
and ignore SIGXFSZ. Require a single write error for the foreign
destination, status 1 and no stdout. Preserve the foreign source, the
previous destination and all hard links. The independent local rename
must still succeed. Both orders now pass. Previously the command also
reported a failed write for the local file.

The other four cases mix a local directory and a foreign file. Perform
and reverse a native rename to establish the expected state, including
the child's hard link and the target parent's link count. At `83b729d7`
the default command returned success with different inode state in
both orders. With `--no-copy` it refused both sources. At `f67781bd`
the pinned local tree receives the destination entry creation and
file access bits. Creation still requires a matching output slot.
Both orders pass, including with `--no-copy`. The file size limit and
prompt cases now run in the direct sweep.

**Nested trees.** In `--move-tree-batch`, the local tree contains a
hard-linked child under a subdirectory and a dangling link. Repeat the
foreign write failure in both orders. During a directory overwrite
prompt replace either or both parents, then accept or decline. Require
the expected inode identities, intact peer entries and the original
prompt, streams and status. At `83b729d7` both write cases and all
three acceptances failed. All eight of these schedules now pass.
The two remaining cases move a foreign tree containing two links to
one regular file and a symlink. At `f67781bd` both orders returned
success with two metadata errors. At `f064c4f6` both fail on the link
timestamp. Both orders now pass. A failed recursive copy can still
leave partial directory contents at the destination.

### Symlink metadata

Run `--copy-link-metadata` in the same guests as the move table.
Use a live and a dangling link with fixed nanosecond modification
time and distinct owner and group. Require clean success, an unchanged
referent and workspace, the same link text and metadata, and source
removal only for a move. At both `83b729d7` and `f67781bd`, all six
cases fail per installation. Both `cp -a` and
`cp -P --preserve=ownership,timestamps` fail to set times, return 1
and leave the destination absent. Cross-mount `mv` reports failed
timestamps and ownership, returns 0 and removes the original link.
The destination has the wrong ownership and modification time.
At `f064c4f6` all six success cases still fail. Both commands return 1
on the timestamp error. The four refusal cases above verify preservation
of the original symlink and any prior destination.
At `5dca0bb8` and `e8e747e9` all six cases pass. The [compiled paths](../release-mir/README.md#link-metadata)
use a single descriptor for the two changes. Reading the link can change its
access time. A separate test measures that time before reading link text.

**Access time.** Run `--copy-link-attributes` on both live and dangling
links. Reset both nanosecond fields after taking the workspace snapshot.
Read the result with `lstat` immediately after the command exits. The
eight modes cover archive, explicit ownership and timestamps, each
attribute separately, cancelling either after archive mode, plain
`-P` and a cross-mount move. Check status, both streams, link text,
owner, group, both times, the rest of the workspace and source removal
only on move. For a time omitted by the request, check that the result
differs from the fixed test value. At `5dca0bb8` all eight `cp` cases
requesting timestamps failed despite clean success. Preparing the source
followed the final link before sampling the timestamps. At `e8e747e9`
preparation honors the decoded no-follow mode. All 16 cases pass.

The separate `--copy-link-selection` replay has 16 cases. Test the
default and `-P`, `-L`, `-H` modes, both orders of `-L` and `-P`, and
both orders of `-a` and `-H`. A following copy must produce an independent
regular file for a live link and diagnose a missing referent for a
dangling one. A no-follow copy must produce an independent symlink with
the same text in both cases. Check both streams, status and the rest
of the workspace. All 16 pass per installation.

The eleven `--transfer-policy` cases also run in the sweep. Pause at an
overwrite prompt and read the child’s effective, permitted, inheritable
and ambient masks. In the privileged fixture, expect effective and
permitted masks of 9 for archive copy, explicit ownership and cross-mount
move. Expect zero for plain copy, cancelled ownership preservation,
local rename and `mv --no-copy`. Require empty inheritable and ambient
sets, decline the prompt and check both operands and streams. The other
four cases require a single ownership diagnostic and status 1 for
`cp -a` and cross-mount `mv` on a live symlink. Inject EIO on
`fchownat` and separately run as UID and GID 65534 without supplementary
groups. The original symlink, its referent and the previous destination
must survive. At `f064c4f6` the three preservation masks were empty and
all four fault cases stopped at the wrong operation.

[LinkMetadata](../../proofs/LinkMetadata.tla) checks 53 distinct states.
One peer may replace a name after pinning. Both successful updates
must apply to the original link. The model checks the prefix completed
on a pin, timestamp or ownership failure and requires descriptor
release before completion. Weak fairness, returning metadata and close
operations, and a diagnostic pipe that eventually drains or closes
suffice for progress. Reopening by name, updating the referent and
ignoring ownership failure each violate the invariant. Waiting forever
after disconnection deadlocks. The model ends before publication. It
does not establish the initial identity, staging-name privacy, rollback
or end-to-end progress.

### Directory-only removal

At `2d314c8b`, nine of the first 15 cases failed per installation. While
`rm` waits for its first answer, a second operand ending in slashes can
change. Decline the first removal and supply an affirmative answer for
any further prompt. In all three modes (`-i`, `-di`, `-ri`), require
ENOTDIR and no second prompt for a replacement file, hard link or symlink.
A missing entry must report ENOENT. An unchanged empty directory may be
removed only in the latter two modes. Check exact messages, status and
a workspace snapshot that includes inode numbers, contents and link counts.

Two more cases change the entry after the directory prompt. The replacement
hard link must survive. At `5ede30d2`, `unlink empty/` and `unlink dir///`
incorrectly reported ENOTDIR on all four installations. A verified
directory requires EISDIR. The guard in `2f3e3d14` returns that error
without issuing a removal. Five `unlink` cases check the complete
diagnostic, failure status, empty stdout and unchanged tree for empty
and nonempty directories, a regular file, a symlink to a file and an
absent name. Two controls check `find -delete` removing a symlink or an
empty directory.
The [compiled decisions](../release-mir/README.md#directory-requirements-during-removal)
and [model](../../proofs/DirectoryOperand.tla) distinguish lookup from the
kernel type check. TLC visited 768 states for one prepared slash operand,
three callers, five possible entry kinds at each point and three fault
choices. Removing either check violates preservation. Preventing error
completion causes deadlock. Progress assumes weak fairness, returning
calls and supplied prompt answers. Same-type replacement, recursive
descent and a peer changing the parent are outside this model.

### Boolean status commands

The [independent expectations](booleans.py) cover four routes for each
name, including both multicall prefixes together. Ordinary arguments
are silent, including invalid UTF-8, an empty argument, near matches,
and combinations of information flags. Only a lone `--help` or
`--version` prints. Verify the entire message. With successful output,
`true` returns 0 and `false` returns 1. When both streams fail, each
returns 1. Keep stdin open without providing data during these checks.

| Applet | Silent arguments | Help | Version | Dispatch routes |
| --- | --- | --- | --- | --- |
| `true` | Exit 0 | 477 bytes, exit 0 | 298 bytes, exit 0 | 4 of 4 |
| `false` | Exit 1 | 481 bytes, exit 1 | 299 bytes, exit 1 | 4 of 4 |

For each flag on the direct route, set the file limit in the child to
every value from zero to the exact message size. Verify the full prefix,
diagnostic and exit status for every limit. Per installation that gives
478 and 299 limits for `true`, 482 and 300 for `false`. These are four
grouped checks in the direct total. Also force ENOSPC on stdout and
limit the diagnostic at every byte boundary. These four additional checks
cover 44 capacities per flag for `true` and 45 per flag for `false`.
Across the installations there are 6,236 stdout capacities and 712 stderr
capacities. Each case checks the accepted bytes, status and workspace.

The operating model starts with a successful launch and policy setup,
a valid Linux argument vector, enough memory, a single thread per process,
stable descriptors and errno, and ordinary Rust library semantics. The
[dispatch projection](../release-mir/port_paths.py) checks all argument
classes and the selected calls. Silent calls have no service dependency or
shared mutation after setup. The [message reader](boolean_messages.py)
checks all 32 combinations of name, flag, dispatch route and stdout result
on each architecture. It checks both outcomes of the diagnostic, all 39
named positive [errno messages](errno.tsv) and the numeric fallback.
The named messages agree with C-locale `os.strerror` on the four Linux
guests. EINTR causes retry. A zero-byte write on a nonempty request
produces EIO. Ten changed messages must be rejected per architecture.

[Lean](../release-mir/README.md#from-output-requests-to-process-status)
checks accepted bytes on both streams and status under arbitrary
interleavings of independent reply streams. Fair scheduling, returning
calls, finitely many interruptions and readers that drain or report an
error are required. The guarantee ends at kernel acceptance. Shared
sinks, durability, forced signal termination, exhausted memory and
nonreturning services remain outside these six decisions.

### Lexical paths

[The independent oracle](lexical.py) locates maximal non-slash runs.
For `basename` take the last run, preserving an empty operand or one slash
for an all-slash operand. Strip one nonempty matching suffix only when a
nonempty stem remains. For `dirname` end after the penultimate run,
preserving interior separators. Return a single slash for a root parent,
or a dot when there is no directory. Dot components remain literal.
The result is independent of filesystem state. Preserve input order and
end each record with newline or NUL as requested.

Each batch includes 5,461 words of length zero through six over slash,
dot, `a` and byte 255, plus nine operands covering option-like names, all
non-NUL bytes and long paths. Both delimiters and eight suffix modes
produce 16 batches for `basename` and two delimiter batches for `dirname`.
Check nine and seven invalid argument lists respectively. For nine and
six valid commands, check exact bytes, status, unchanged workspace and
the diagnostic for a full sink, both reader release orders, a nonblocking
sink and a one-byte limit. Also replay each invalid list with the same four
schedules and a one-byte diagnostic limit. Require exit 1, no stdout and
only the accepted diagnostic prefix. In each profile the 16 invalid lists
contribute 64 pairs and 16 partial writes.

Count the following contracts independently for each command. They can
overlap on a single invocation. All applicable modifiers and combinations
belong to the contract, including repetition, short bundles, unique long
prefixes, attached and separate arguments, and the end-of-options marker.

| Contract | Required behavior | Names |
| --- | --- | --- |
| `single` | Select the byte component described above. | Both |
| `zero` | Replace every line terminator with NUL. | Both |
| `multiple` | Process all names in order. For basename use `-a` or `--multiple`. | Both |
| `help`, `version` | Stop parsing at the information flag. Write exactly the selected response. | Both |
| Invalid arguments | Reject malformed options, missing values or paths and excess operands before output. | Both |
| `suffix` | Interpret the second ordinary operand as a suffix. | basename |
| `attached` | `-s` or `--suffix` consumes the attached or next value, even if empty or option-like. This implies multiple mode. | basename |
| `repeated` | Use the last explicit suffix for every operand. | basename |
| `literal` | Stop interpreting options at the first operand. | basename |
| `interspersed` | Accept options after operands until the marker. | dirname |

With stdin held open, check those commands through the direct name,
`rustbox-primitives`, `rustbox-fs` and both prefixes. Test all 255 non-NUL
bytes inside a bundle and 71 and 36 spelling and combination cases.
Including the rejection replays gives 77 and 46 grouped checks respectively.

The [release projections](../release-mir/components.py) and
[Lean checks](../release-mir/Components.lean.in) cover five countdown
loops, proper suffix removal, operand counts, delimiter, order and
descriptor after parsing. Seven theorems and 16 negative witnesses run
per architecture. [The parser reader](../release-mir/option_steps.py)
checks the wrapper, helper bodies, version and usage constants, and all
29 and 15 nonempty long prefixes. Each command's keys have distinct
initials. [Sixteen theorems](../release-mir/OptionSteps.lean.in) check
parser decisions, arbitrary bundles, offset bounds, consumption of a
separate value, the transition to literal operands and the direct help
and version returns. Seventeen changed decisions must fail per architecture.

The [output proof](../release-mir/Output.lean.in) covers the normal
returned write and diagnostic-only failure. These contracts use the
Boolean operating assumptions above. They also assume standard iterator,
slice and vector semantics, correct first-equals splitting and prefix
matching, and integer display. Lean uses the same outer parser traversal
for the extracted and independent option rules. It checks those rules
for arbitrary argument lists. The traversal and resolver rely on the
complete compiled graphs, the finite table check and guest observations.
The decisions cover the installed path commands. They confer no parser
credit on another caller with a different option table.

### Blocked and failed writes

Each emitting case uses the same command, input and workspace in a
two-CPU guest. Observe a blocked Linux write and its exact descriptor in
`/proc` before starting the peer. A launcher can delegate the write to its
child. Inputs must fit the guest pipe. Each pair has an eight-second limit.

1. Resume one writer and give the other `/dev/full`.
2. Block both writers on separate full pipes. Close the first reader,
   wait for that writer to exit, then drain the second pipe through EOF.
3. Repeat with the draining reader first. Both pipe tests inherit ignored
   SIGPIPE so the writer can handle the error.
4. Hold the first writer and give the peer a separate full pipe with
   O_NONBLOCK. Keep the reader open. Require the peer to exit before
   unblocking the first writer. Verify the entire padding and EOF on the
   nonblocking pipe.
5. Separately allow exactly one byte before a 64 KiB file limit with
   SIGXFSZ ignored. Require the expected first byte and failure status.
   Random identifiers must start with a lowercase hexadecimal digit.

For cases 2 and 3 both writers must be blocked before releasing either
pipe. This includes two [failed launches](#named-command-lifetime) using
the same lock file. The schedule establishes overlap at the writes only.

Full has 334 stderr and 17 stdout boundary pairs. Compact omits
`objdump` on stderr. Nineteen silent boundaries get separate emitting
cases. For `true` and `false` test both information options, ignored
extra operands and their ordinary silent exits separately. Their information
output is checked by prefix and replay. The [compiled checks](../release-mir/README.md#diagnostic-failure-decisions)
cover the decision to print and the status, excluding exact banner text.

The two architectures and two profiles contribute 15,232 direct checks,
including 9,088 writer pairs and 2,272 one-byte failures. The
[write proofs](../release-mir/README.md#from-output-requests-to-process-status)
bound attempts and cover errors after arbitrary proper prefixes in the
two extracted loops. They assume returning calls.

[WriterProgress](../../proofs/WriterProgress.tla) checks three units of
output, partial delivery, optional locking and at most one interruption per
writer. A nonblocking failure consumes no bytes and precedes the first
delivery unless the caller waits on a lock. TLC visited 1,284 states.
Waiting for exit before draining, withholding a lock after exit and
refusing to return on a full nonblocking pipe each produced a deadlock. The model
assumes weak fairness, independent sinks and a responsive reader. Shared
sinks, arbitrary helper lifetimes and unreturning calls remain open.

### Permission failure during a successful change

For 22 filesystem commands, start an unprivileged caller and block its
diagnostic. Check the original workspace, run the same command as root,
snapshot the result and confirm the first caller is still waiting.
Drain or disconnect the reader in separate runs. The denied caller must
exit 1 without changing the result. Require a permission diagnostic when
draining. `tee` must still deliver the input to stdout. The 176 pairs check
operations in [change](effects.py), excluding `sync`.

[DeniedPeer](../../proofs/DeniedPeer.tla) treats the permitted change as an
atomic commit. It checks preservation and eventual completion with a
cooperating reader under weak fairness. A late rollback must violate
preservation. Holding an exclusive lock while reporting denial must deadlock
when the reader waits for commit. The model leaves the actual mutation
algorithm, device failures and persistence after power loss open.

At `fecbdfac` the focused cases reproduced 14 failures across 13 commands
on each installation. The following are the required results when stderr
rejects the diagnostic.

| Command | Required result |
| --- | --- |
| `chrt`, `ionice`, `prlimit`, `setpriv`, `setsid`, `taskset`, `unshare` | Preserve 127 for a missing executable. |
| `time` | Preserve missing-command status 127 and child exit 23. Fail with 1 if a successful child loses the timing report. |
| `mount`, `umount` | Preserve operational failure 32. |
| `sort` | Preserve input error 2, distinct from disorder. |
| `blkid` | Preserve 8 on an image with ext and SquashFS signatures. |
| `od` | Preserve status 1 and the final address line after an input error. |

### uutils comparison

In disposable ARM64 and x86_64 guests, Rustbox full at `6ae902cd` and
[upstream 0.13.0](https://github.com/uutils/coreutils/releases/tag/0.13.0)
both passed the 16 mixed pairs. The upstream binaries came from the
release's Linux musl archives, verified against the release asset hashes.
For the comparison, invoke the multicall binary through command symlinks.

Start each copy with 24 KiB of `Z` in `src`, three bytes `old` in `dst`,
a hard link to `dst` and an open reader on it. Apply the 4 KiB file limit
and ignored SIGXFSZ from [writes.py](writes.py). Both implementations
returned 1 with diagnostics in all four rows on each architecture.

| Command | Implementation | Destination after failure | Alias and open reader |
| --- | --- | --- | --- |
| `cp src dst` | Rustbox | old | old |
| `cp src dst` | uutils | 4 KiB prefix | 4 KiB prefix |
| `install src dst` | Rustbox | old | old |
| `install src dst` | uutils | 4 KiB prefix | old |

These observations distinguish publication policies for regular files.
They establish no general reliability ranking.

## Probe strength

The [index](index.py) records five counts per command in `commands.csv`.
These count distinct scheduled checks in `jobs.json` and `direct.json`.
The table assigns each installed name to the first applicable row.
It excludes the Rust drivers, guest suites and separate proofs.

| Strongest generated check | Full | Compact |
| --- | ---: | ---: |
| Compare stdout and status with a reference | 5 | 5 |
| Require exact stdout and success | 1 | 1 |
| Require nonempty stdout and success | 8 | 8 |
| Check rejection, possibly with a diagnostic | 89 | 89 |
| Help or version only | 131 | 131 |
| No scheduled probe | 76 | 75 |

The two architectures produced identical tables. For example, the generated
checks for `install` are informational only. Its [backup tests](../release-mir/README.md#numbered-backups)
check specific filesystem effects separately. No row establishes complete
command behavior. A test that invokes help or version cannot count toward
the behavior that its text advertises.

### Backup change replay

All four builds produced the same 44,020 source rows, 119 reference jobs
and 1,586 direct jobs. Each Linux guest profile passed the 119 comparisons,
eight scripts, 38 boundary checks, 28 independent checks, 1,586 direct checks
and 18 properties with no failed subcommands. Of the direct checks, 1,460
test help or version output.

The raw Rust score remains 706/734 in each profile. Across the four builds
the [report](report.py) matched the previous guest logs by case name. All
3,332 passing and 112 failing case results were unchanged. The report exited
nonzero as intended. The historical control results below explain why
the independent checks are separate.

## Results against 94cc1a45

Both full and compact on ARM64 and x86_64 gave the same results in disposable
Linux 6.12 QEMU guests with no disk or network. Counts are per installation.

| Workload | Before | After |
| --- | ---: | ---: |
| Registered Rust tests | 690/693 | 690/693 |
| Alternate sed suite | 16/41 | 16/41 |
| Distinct GNU comparisons | 116/119 | 119/119 |
| Standalone scripts | 8/8 | 8/8 |
| Boundary checks | 38/38 | 38/38 |
| [Existing reference suite](../toolchain/reference-profile.sh) | 561/561 | 561/561 |
| Additional direct checks | 1,586/1,586 | 1,586/1,586 |
| Archived properties, 32 cases each | 18/18 | 18/18 |

Across the four installations, all 3,320 previously credited cases in
results.csv still passed and 12 failures became passes. The direct checks,
boundary checks and properties have separate logs.

On each architecture [GNU controls](controls.sh) ran 82 of the same Rust
assertions with GNU sed 4.9 and gawk 5.2.1. They failed the same 25 alternate
sed tests, the registered hold-space newline test and the AWK replacement
escape test. Rustbox also timed out on an AWK loop reading a path without
`--input`. All 28 remain recorded as failures.

[Independent checks](contracts.py) passed for all 28 cases on all four
installations. They cover 23 sed fixtures with and without final newlines,
two matching callnum lines, hold-space reversal and Rustbox's own version
banner. AWK checks distinguish the two levels of ampersand escaping and
require an explicit file declaration. An undeclared read returns -1, which
is true in an AWK while condition. The original unguarded loop times out.
The report requires the independent checks and keeps the raw score separate.

Of 680 test files, 66 went
into the Rust driver, one into the property driver and eight standalone
scripts ran. The remaining 605 files have inventory records only in this run.

## Changes and size

The installed changes affect only AWK and bc. They add no dependencies.

* Under `POSIXLY_CORRECT`, AWK handles `true`, `false` and literal `echo`
  in memory for `system()` and one input pipe. The shared echo renderer
  supplies bytes. Words use ASCII alphanumerics or `+,-./:_` and split on
  spaces or tabs. No shell runs. The default generator profile retains its
  previous restrictions.
* bc diagnoses an argument count mismatch, skips the remaining statements
  in that input unit and continues at the next one. This matches GNU bc's
  output and status. The diagnostic text differs.

The previous archive and system changes remain covered.

* findmnt uses the existing mount and fstab parsers with iterative tree
  traversal. Query expressions support equality and inequality.
* lscpu shares taskset masks and reads sparse CPU and cache tables under
  a selected sysroot. JSON support covers tables.
* diff preserves filename bytes and reports both unreadable directories.
  It can identify two names for one directory. Recursive traversal still
  rejects other symlink entries.
* Archive readers enforce RUSTBOX_MAX_ITEM_BYTES per member. Standalone
  decoders apply it across concatenated frames per input. A positive
  RUSTBOX_MAX_EXPANSION_RATIO limits decoded bytes per input byte read.
  Display aliases also cap expansion at 100 times the bytes read after
  1 MiB of output, except for legacy LZ4 kernel blocks. Explicit limits
  apply to those blocks too. Limited streams buffer up to 2 MiB of stdout
  before streaming. A late failure can leave earlier stdout visible.
  gzip -l reports aggregate sizes per input.

A follow-up on Linux 6.12.121 passed [206 archive checks per installation](../archive-codecs/installed.py),
including rejected named writes for five formats, the legacy LZ4 fixture,
the 1 MiB display guard, the 2 MiB stdout buffer and 2,343 GMP members. The [mount checks](../rootfs/mounts.py)
passed 31 util-linux comparisons, the live tmpfs list and five fstab cases.
[ArchiveSpec.lean](../../proofs/ArchiveSpec.lean) proves the saturating
budget comparison equivalent to a bounded sum and unbounded ratio checks.
The [callback checks](../release-mir/budget.py) cover the read counter,
output budget and ordered writes. The enclosing loop remains open. TLC explored 226 publication states and 53
worker states in the existing archive models without an invariant failure.

| Installed executable bytes | Full | Compact | Increase per profile |
| --- | ---: | ---: | ---: |
| ARM64 | 5,609,432 | 5,139,488 | 3,216 |
| x86_64 | 6,613,632 | 6,116,496 | 4,240 |

Each executable is counted once. Test dependencies stay in this separate
Cargo workspace. [CutPositions.lean](../../proofs/CutPositions.lean) proves
composition across complete input units and the final-byte selection rule.
The proof assumes the decoder has already separated incomplete tails.

## Reproduce

Use the repository toolchain, Lean 4.36 and Python 3.9 or newer. Run from the
repository root. Supply an installed full stage and repeat the driver build
with the x86_64 Linux musl target. Use the matching target linker.

```sh
python3 tests/qualification/index.py "$FULL/usr/bin" "$OUT"
cargo test --frozen --manifest-path tests/qualification/Cargo.toml \
  --target aarch64-unknown-linux-musl --release --no-run
```

To include module attribution in files.csv, append the two emitted
`release/deps/posix-*.d` files to the index command after building both drivers.
Individual script outcomes are in results.csv.

The index calls the checked-in generator functions without their Docker runners.
The frozen 511 names reproduce the old generator input. Installed names are
read separately. All 44,020 generated records matched the local archived JSONL
exactly, including the probes. When present those files are checked on every
run. The index also checks the source lines or their stored 180-character
prefixes. The rows reference 379 separate source files. The HTML generator
selects XCU and upstream manuals only. XBD, XSH, XRAT and the other API files
still need their own semantic checks. The 301 GNU extension entries retain
their package scope.
Of 44,020 records, 2,569 request a comparison and yield 119 distinct jobs.
Another 8,486 rows map to 1,586 direct checks using the direct column
and direct.json. These cover help and version output, diagnostics, nonempty
output or exact output. A passing help probe establishes only that a command
responded. The remaining 32,965 rows receive no execution credit.
XCU name overlap is 93/171 and GNU bootstrap name overlap is 105/108.
Neither establishes compatibility.

In a disposable Linux guest, install the two test executables as /qa/posix
and /qa/properties. Copy jobs.json, direct.json, this directory’s shell and
Python files and the eight backup/tests scripts named in run.sh into /qa.
Provide both stages,
procfs, sysfs, devtmpfs, devpts, a writable /tmp, /shell/sh linked to Bash, Python 3.11,
GNU coreutils, gawk, bc, m4, diffutils, grep and sed. Use absolute paths.
For the cpio fixture, put sample.txt in a temporary directory and run
`echo sample.txt | cpio -o -H newc > /qa/sample.cpio` there. Run
`sh /qa/extended.sh /qa /full/usr/bin /compact/usr/bin` separately on the
candidate. The wrapper records failed subprocesses even when an archived
property skips a failed encoder. The readelf fixture uses the installed
rustbox-primitives executable in place of the archived multicall executable.
Run as root for the directory test that switches to an unprivileged uid.
Capture the console of each build and architecture, including the two markers
below. Apply an outer guest deadline. A nonzero suite result means gaps remain.

```sh
rc=0
sh /qa/run.sh /qa /full/usr/bin /compact/usr/bin || rc=$?
echo "SUITE_RC $rc"
sh /qa/controls.sh /qa || echo "GNU_RC $?"
echo QA_COMPLETE
exit "$rc"
```

The adapter resolves commands against the selected stage after env -i and
keeps streams attached directly for cut and dd. The oracle compares status
and stdout, except for explicitly diagnostic probes which require both sides
to fail with stderr. Each reference must be distinct from the candidate.
The existing reference suite runs separately after SUITE_RC on the candidate.

```sh
lean proofs/CutPositions.lean
lean --run proofs/CompareLimit.lean arm-after.log x86-after.log
python3 tests/qualification/report.py "$OUT" \
  arm-before.log arm-after.log x86-before.log x86-after.log
```

The report writes results.csv, returning failure for remaining gaps. Join the
oracle case number to the job column in rows.csv. The Lean theorem establishes
the byte cutoff for any common prefix and two unequal last bytes. Its trace
check compares eight observed statuses for each installation. Changing the
1K observation from 1 to 0 was rejected. The parser, runtime library and
complete command implementations still require separate refinement.
