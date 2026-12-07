# GNU Coreutils differential tests

GNU Coreutils 9.11 is the pinned command-line oracle.  The scope manifest has
109 CLI names and orders implementation as `small`, `medium`, then `fat`.
Aliases remain separate test subjects because their invocation names affect
help, diagnostics, and sometimes behavior.

The production registry routes all 109 names to native `no_std` Rust
implementations, with no embedded GNU executable fallback. It passes all 63
upstream-original wrappers, all 71 complex suites, and 10,900/10,900 cases
from the 100-iteration grammar-aware fuzz registry (seed 20260824). Helper
code is compiled from Rust; no C helper source or C compilation step remains.

The 2026-08-27 global production gate builds the full registry cleanly for the
x86_64, AArch64, ARMv7, and RISC-V 64 GNU and musl targets. All eight artifacts
are stripped; GNU artifacts are dynamically linked PIE executables and musl
artifacts are static. Every clean-build `execve` trace has zero C-family or
assembly source arguments and zero native compiler invocations. The strict
structural audit is consequently 109/109 verified.

All execution belongs inside the disposable Alpine chroot created with
`apk.static`.  The runner rejects the host and has no host-binary fallback.

## Test layers

- `coreutils-small.sh` retains deterministic simple, invalid, complex,
  permuted-option, empty-operand, filesystem-effect, and environment cases.
- `coreutils-original.sh` runs the complete unchanged upstream
  `misc/coreutils.sh` regression. `coreutils-complex.sh` compares the pinned
  102-program `--enable-single-binary=symlinks` oracle over direct and unknown
  `argv[0]`, normal and shebang dispatch, `install`/`ginstall`, every frontend
  option state, `PR_SET_NAME`, close-stdout failures, and 1,000 seeded weird
  argument combinations. The oracle's AArch64 dynamic-library directory and
  `/proc` are mounted read-only in the disposable chroot.
- `boolean-complex.sh` covers the exact sole-option recognition rule for
  `true` and `false`, ignored weird/multiple argument forms, and strengthens
  upstream `false-status.sh` by comparing `/dev/full` diagnostic bytes. It
  adds two 1,000-case replayable weird-argv seeds; `boolean-original.sh` runs
  the unchanged upstream regression with compilation disabled.
- `basename-original.sh` runs the complete upstream `misc/basename.pl`
  corpus. `basename-complex.sh` adds option abbreviations and clustering,
  root/trailing-slash and suffix states, NUL records, write failures, and
  seeded weird argv combinations.
- `dirname-original.sh` runs the complete upstream `misc/dirname.pl` corpus.
  `dirname-complex.sh` adds the pinned gnulib leading/redundant-slash states,
  GNU option permutation, POSIX stopping, NUL records, write failures, and
  seeded weird argv combinations.
- `link-unlink-complex.sh` covers both direct syscall frontends: standard-only
  option permutation, POSIX stopping (including a later literal `--`), arity
  and quote/quoteaf diagnostics, hard-link inode identity, symlinks,
  directories, existing entries, write failures, resulting trees, and seeded
  argv combinations. It adds 42 deterministic, 4,000 focused, and 800
  registry-grammar comparisons across seeds 20260827 and 314159265. The full
  AArch64-musl registry and focused shared ARMv7-musl artifact are static and
  stripped; the clean build trace contains no C-family source argument or C
  compilation. Coreutils 9.11 has no dedicated original link/unlink regression
  file.
- `hostid-whoami-complex.sh` covers their standard-only option permutation,
  POSIX stopping, canonical abbreviated-option diagnostics, live host/user
  identity output, normal/help/version write failures, and seeded argv
  combinations. Coreutils 9.11 has no dedicated original hostid/whoami
  regression file.
- `logname-complex.sh` covers standard-only permutation, POSIX stopping,
  canonical diagnostics, no-login and output-failure paths, and seeded argv.
  It separately proves that the musl production artifact uses the pinned
  gnulib loginuid/utmp/tty-owner replacement and never musl libc's forged
  `LOGNAME` fallback. Coreutils 9.11 has no dedicated original logname test.
- `yes-original.sh` runs the complete unchanged upstream `misc/yes.sh`,
  including BUFSIZ boundaries, thousands of operands, `/dev/full`, non-pipe
  output, and injected zero-copy syscall failures. `yes-complex.sh` adds exact
  standard-option permutation/POSIX stopping, empty and multiline operands,
  every pinned repeat-buffer threshold, close-stdout failures, non-pipe splice
  behavior, and 1,000 reproducible bounded endless-output comparisons.
- `tty-original.sh` runs the complete unchanged upstream `tty/tty.sh`.
  `tty-complex.sh` adds every short cluster and long abbreviation, GNU/POSIX
  ordering, canonical option diagnostics, closed/non-terminal input, exact
  command-specific write failures, and 1,000 seeded combinations. A compiled
  PTY harness gives both implementations the same fresh controlling terminal
  and compares its unnormalized pathname, status, stdout, and stderr. Its
  checkpoint evidence adds 2,000 focused comparisons and 400 registry cases
  across seeds 20260827 and 314159265. The full AArch64-musl registry and
  focused ARMv7-musl artifact are static and stripped; clean build and
  upstream traces contain no C-family source argument or C compilation.
- `printenv-original.sh` runs the complete unchanged upstream
  `misc/printenv.sh`. `printenv-complex.sh` adds the hidden `-i`/`-u` parser
  surface, non-permuting option stops, long abbreviations, NUL records,
  repeated/missing/nonstandard names, direct ordered environment traversal,
  `NAME=VALUE` rejection, output failures, and 1,000 seeded combinations.
- `nproc-original.sh` runs all five upstream nproc tests; its synthetic
  cgroup-v2 hierarchy and scheduler-interposition test is mandatory, while the
  real-systemd test retains its systemd prerequisite skip. `nproc-complex.sh`
  adds every long abbreviation, target-width saturating ignore values,
  GNU/POSIX ordering, exact OpenMP nesting/whitespace grammar, live affinity
  and quota state, output failures, and 1,000 seeded combinations.
- `users-complex.sh` structurally exercises the file-backed `readutmp` path:
  every standard-option abbreviation and GNU/POSIX ordering state, exact
  AArch64 utmpx records, user/non-user types, bounded and embedded-NUL names,
  trailing spaces, empty trimmed names, duplicates, bytewise sorting,
  truncated tails, explicit-versus-default stale PID filtering, and
  close-stdout failures. It adds 35 deterministic, 2,000 focused, and 400
  registry-grammar comparisons across seeds 20260827 and 314159265, including
  mandatory expected-output assertions. The full AArch64-musl registry and
  focused ARMv7-musl artifact are static and stripped; the clean build trace
  contains no C-family source argument or C compilation. Coreutils 9.11
  contains no dedicated original `users` regression program.
- `ls-complex.sh` exercises the full shared `ls`/`dir`/`vdir` listing engine,
  including `vdir`'s implicit `-l -b`, alias help/diagnostics, explicit format
  precedence, and `--dired` behavior. Its checkpoint adds 2,000 focused shared
  comparisons and 400 `vdir` registry cases across seeds 20260827 and
  314159265. Coreutils 9.11 has no dedicated original `vdir` regression. The
  full AArch64-musl registry and focused shared ARMv7-musl artifact are static
  and stripped; the clean build trace contains no C-family source argument or
  C compilation.
- `groups-original.sh` runs all three unchanged upstream groups regressions.
  `groups-complex.sh` adds 44 deterministic and 1,000 seeded comparisons over
  standard-option permutation, POSIX stopping, multiple-user continuation,
  quoting, current identity, output failures, and a temporary passwd/group
  corpus. The corpus proves primary/supplementary ordering and GNU's distinct
  named-versus-current duplicate behavior, then restores both databases
  byte-for-byte.
- `echo-original.sh` runs the complete unchanged upstream `misc/echo.sh`.
  `echo-complex.sh` adds 43 deterministic and 1,000 seeded comparisons over
  every valid/invalid option cluster and ordering, sole versus non-sole long
  options, POSIX default escapes, all V9 escapes, incomplete hex, four-digit
  octal and byte overflow, `\\c` early termination, embedded bytes, and normal,
  stop, help, and version output failures.
- `sync-original.sh` runs the complete unchanged upstream `misc/sync.sh`,
  excluding only its explicit very-expensive filesystem-wide variant.
  `sync-complex.sh` adds 44 deterministic and 2,000 seeded comparisons over
  GNU/POSIX option ordering, conflict precedence, global/file/data/filesystem
  modes, read-only and write-only files, directories, symlinks, FIFOs,
  multiple-error continuation, saved open errno, quoting, and help/version
  output failures. Each invocation has a watchdog; another 400 registry cases
  run across the same two recorded seeds.
- `pwd-original.sh` runs all three unchanged upstream `tests/pwd` regressions,
  including the Perl long-directory program with its faulted `getcwd` syscall.
  `pwd-complex.sh` adds 66 deterministic and 1,000 seeded comparisons over
  every option/abbreviation/cluster, GNU permutation and POSIX stopping,
  logical `PWD` textual and inode validation, ignored operands, output
  failures, and the structural directory walk. Its forced-`ENOSYS` cases
  cover root, ordinary paths, the cross-device `lstat` branch through
  `/dev/shm`, reverse-buffer growth, and a 4,506-byte pathname.
- `arch-original.sh` runs unchanged Coreutils 9.11 `misc/arch.sh` with
  compilation disabled. `arch-complex.sh`, `hostname-complex.sh`,
  `uname-complex.sh`, `nice-complex.sh`,
  `rmdir-complex.sh`, and `sleep-complex.sh` compare their complete GNU/POSIX
  parser surfaces, complex operand behavior, effects, and seeded argv
  combinations. `arch-complex.sh` includes the complete
  `tests/misc/arch.sh` relation and close-stdout failures.
  `hostname-complex.sh` also covers the native query path,
  close-stdout failures, the POSIX post-operand delimiter state, and real
  empty/spaced/boundary/overlong NAME effects inside private UTS namespaces.
  `nice-complex.sh` additionally compares its pinned
  `getpriority`/`setpriority` query and adjustment path, exec statuses, and
  stdout/stderr failures, with 1,000 seeded cases by default.
  `rmdir-complex.sh` adds 46 deterministic parser/path/topology/effect and real
  `/dev/full` comparisons plus 1,000 seeded filesystem-aware cases by default.
  `sleep-complex.sh` adds 47 deterministic parser/numeric and real `/dev/full`
  comparisons plus 1,000 seeded operand/option cases by default. Its checkpoint
  evidence uses two independent 1,000-case seeds and two 200-case registry
  seeds.
- `nice-original.sh`, `rmdir-original.sh`, and `sleep-original.sh` run every
  dedicated GNU Coreutils 9.11 upstream regression for those commands.
  `rmdir-original.sh` runs as UID/GID 65534 through the Rust-only drop helper,
  so the EPERM and unreadable-directory paths execute rather than skip.
  Coreutils 9.11 contains no dedicated original hostname or uname regression
  file, so their source-derived deterministic and differential suites are the
  complete available command-specific corpus. The shared `arch`/`uname`
  checkpoint adds 65 deterministic, 4,000 focused, and 800 registry-grammar
  comparisons across seeds 20260827 and 314159265. The full AArch64-musl
  registry and focused shared ARMv7-musl artifact are static and stripped;
  clean build and upstream traces contain no C-family source argument or C
  compilation.
- `stty-original.sh` runs all five unchanged Coreutils 9.11 `tests/stty`
  programs through a Rust PTY harness with a fresh controlling terminal. All
  four runnable programs pass. `bad-speed.sh` reports its explicit prerequisite
  skip because it requires compiling a C `LD_PRELOAD` interposer and the
  checkpoint forces `CC=false`. `stty-complex.sh` adds 110
  deterministic option/mode/control-character/speed/device/debug/locale/write-
  error comparisons and 2,000 seeded weird setting combinations across two
  recorded seeds; every case compares exit status, stdout, stderr, and the
  resulting GNU-formatted terminal state.
  The registry adds 400 no-TTY parser comparisons across two recorded seeds.
- `sum-original.sh` runs both unchanged Coreutils 9.11 `tests/cksum/sum.pl`
  and `sum-sysv.sh` regressions using host Perl and the focused Rust applet.
  The latter exercises System V byte accumulation beyond 2^32. No C helper or
  compilation step is used. `sum-complex.sh` adds 25 deterministic and 2,000
  seeded parser/checksum/operand comparisons; the registry adds 400 cases.
- `b2sum-original.sh` transcribes the unchanged Coreutils 9.11
  `tests/cksum/b2sum.sh` mixed-length, awkward-name, OpenSSL-tag, historical
  crash/overflow, last-length, and reference-vector regressions.
- `b2sum-complex.sh` checks all BLAKE2b block/I/O boundaries, variable digest
  lengths, tagged and untagged verification records, malformed lists, escaped
  filenames, stream errors, POSIX stopping, and every close-output path.
- `numfmt-original.sh` runs the complete original Coreutils 9.11 `numfmt.pl`
  suite against Rbox, including its generated suffix matrix and NUL records.
- `numfmt-complex.sh` compares every option and abbreviation, decimal and
  suffix boundaries, unit scaling, every rounding and invalid mode, exact
  33-digit values, ordered size diagnostics, fields, multibyte and NUL
  delimiters, formats, padding, headers, unterminated records, output failures,
  a bounded-memory stream, and seeded randomized option/operand combinations.
- `mkfifo-complex.sh` compares every option, option permutation, symbolic and
  numeric mode behavior under six umasks, diagnostics, and resulting FIFO
  types/modes, close-stdout failures, plus 1,000 seeded randomized flag and
  operand combinations by default.  Its metadata traversal does not depend on
  the separately audited Rbox `find` applet.
- `mkfifo-original.sh` runs the applicable unchanged Coreutils 9.11
  `tests/misc/mknod.sh` restrictive-umask FIFO regression against Rbox.
- `mknod-complex.sh` adds type mnemonics, base-0 major/minor parsing and range
  errors, operand arity, device metadata, six umasks, and randomized flag,
  numeric, type, and operand interactions.  It includes C-whitespace,
  unsigned-width, full Linux device encoding, `NODEV`, and close-stdout
  boundaries, and runs 1,000 seeded cases by default without using Rbox find.
- `mknod-original.sh` runs the applicable unchanged Coreutils 9.11
  `tests/misc/mknod.sh` restrictive-umask regression against Rbox mknod.
- `mktemp-complex.sh` normalizes only generated alphanumeric name spans while
  comparing output length, literal pathname structure, exact diagnostics,
  file/directory metadata, dry-run effects, six umasks, and TMPDIR variants.
  It additionally locks `filenamecat` root/trailing-separator states,
  close-stdout cleanup, and runs 1,000 seeded cases by default.  Its Bash byte
  normalizer and globstar metadata walk avoid unaudited Perl/find dependencies
  inside the bootstrap chroot.
- `mktemp-original.sh` runs all four unchanged Coreutils 9.11 mktemp programs
  against the static native artifact on the host, where the upstream Perl and
  strace prerequisites are available.
- `nohup-original.sh` runs the complete original Coreutils 9.11
  `tests/misc/nohup.sh` in a forced noninteractive descriptor environment.
- `nohup-complex.sh` compares every stdin/stdout/stderr terminal combination,
  closed stdout, original-stderr restoration, child arguments/status/signals,
  HOME fallback, modes/append effects, POSIX failures, and failed advisory
  and close-output writes.  It uses a supplied static `RBOX_GNU_NOHUP_PTY`
  helper or compiles `nohup-pty.rs` inside a chroot exposing devpts/`/dev/ptmx`,
  and runs 1,000 seeded cases by default.
- `pathchk-complex.sh` enumerates the complete nonpermuting option grammar,
  configured 14/15, 255/256 component/path boundaries, hostile bytes,
  lstat/pathconf topology, canonical diagnostics, and close-output failures,
  then runs 1,000 seeded argv cases.
- `pathchk-original.sh` runs unchanged `tests/misc/pathchk.sh` after a supplied
  static `run-as-uid.rs` helper drops to uid/gid 65534 without C machinery.
- `kill-original.sh` runs the complete original Coreutils 9.11
  `tests/misc/kill.sh` against the native implementation.
- `kill-complex.sh` compares the complete signal list/table and parser surface,
  pinned GNU/glibc real-time range and C-locale descriptions, POSIX stopping,
  and output failures, then validates TERM, HUP, USR1, KILL, STOP/CONT,
  multiple-PID, and negative process-group effects only against controlled
  child processes. It adds 56 deterministic and 1,000 seeded cases.
- `mkdir-original.sh` runs every non-mounting original Coreutils 9.11 mkdir
  regression; platform-specific ACL/SELinux/SMACK tests retain upstream skips.
- `mkdir-savewd-unprivileged.sh` runs the source-specific unreadable-CWD cases
  as UID/GID 65534, proving `savewd` failure, absolute continuation, fork
  delegation, and relative restoration against the pinned GNU binary.
- `mkdir-complex.sh` compares complete option and symbolic-mode grammars,
  exact diagnostics, modes and object types under six umasks, parent/final
  distinctions, special bits, slash/dot forms, symlinks, output failures, and
  1,000 seeded randomized argv combinations by default.
- `readlink-original.sh` runs all eight unchanged Coreutils 9.11
  `tests/readlink` programs against the native applet.
- `readlink-complex.sh` compares the complete parser and delimiter surface,
  POSIX stopping, diagnostics and output failures, raw symlink values,
  canonicalization modes, trailing `/`, `/.`, and `/..` suffix states,
  dangling links, cycles, and long acyclic chains, then adds 1,000 seeded
  option/path combinations by default.
- `realpath-original.sh` runs the complete original Coreutils 9.11
  `tests/misc/realpath.sh` against the native canonicalization path.
- `realpath-complex.sh` compares all canonicalization, existence, logical,
  physical, no-symlink, relative-base/to, quiet, NUL, path-graph, and errno
  interactions plus seeded option/operand combinations.
- `truncate-original.sh` runs the complete original Coreutils 9.11 truncate
  directory; account- and privilege-dependent prerequisites retain skips.
- `truncate-complex.sh` compares GNU getopt state, every signed size modifier,
  decimal/IEC suffixes, overflow, references, IO blocks, FIFOs, symlinks,
  multi-file aggregation, diagnostics, and resulting file metadata/content,
  with two 1,000-case replayable filesystem-aware seeds.
- `tee-original.sh` runs both complete original Coreutils tee regressions,
  including broken pipes, nonblocking FIFOs, `/dev/full`, and early exit. Both
  pass with an existing pinned configuration header and no configure or
  compilation step.
- `tee-complex.sh` compares parser modes, binary input, append/truncate effects,
  error-mode abbreviations, dash operands, diagnostics, and randomized argv.
  Its checkpoint passes 32 deterministic, 2,000 focused randomized, and 400
  registry cases across seeds 20260827 and 314159265.
- `uptime-complex.sh` compares standard-option permutation and POSIX stopping,
  explicit utmp operands and failures, boot-time formatting, status and exact
  diagnostics; only live clock and load-average number fields are normalized.
- `runcon-original.sh` runs both original Coreutils runcon regressions; the
  no-reorder test is unconditional and compute correctly skips without an
  active SELinux policy.
- `runcon-complex.sh` compares the non-permuting short/long option grammar,
  required arguments, abbreviations, duplicates, context/command boundaries,
  exit status 125, diagnostics, and seeded randomized argv combinations.
- `rm-original.sh` runs every safe non-mounting original Coreutils rm
  regression; account, platform, and expense prerequisites retain upstream
  skips, while mount-changing tests are reserved for a private namespace.
- `rm-complex.sh` compares every documented and hidden option, GNU/POSIX
  parsing and precedence, argument-value abbreviations, quoting, file types,
  physical recursive traversal, symlinks, prompts, root guards, diagnostics,
  verbose order, and resulting trees plus seeded randomized argv and input.
- `cat-original.sh` runs every original Coreutils 9.11 cat regression; the
  kernel/configuration-dependent splice test retains its upstream skip.
- `cat-complex.sh` compares the complete option grammar, all byte values,
  buffer boundaries, cross-file numbering/squeeze/CR state, GNU/POSIX parsing,
  stdin reuse, self-output protection, write failures, and randomized argv.
- `chcon-original.sh` runs both original Coreutils 9.11 chcon regressions; the
  full context mutation test retains its active-SELinux prerequisite skip.
- `chcon-complex.sh` compares the complete option and traversal grammar,
  full/component/reference contexts, raw xattr bytes, recursive postorder,
  symlink policies, root protection, exact diagnostics, and randomized argv.
- `chgrp-original.sh` runs the complete original Coreutils 9.11 chgrp
  regression directory with account and platform prerequisites preserved.
- `chgrp-complex.sh` compares the complete option/userspec grammar, filtered
  and reference changes, reporting, raw uid/gid/type/mode effects, symlink and
  recursive traversal policies, cycles, root protection, and randomized argv.
- `chmod-original.sh` runs the complete original Coreutils 9.11 chmod
  regression directory with account and platform prerequisites preserved.
- `chmod-complex.sh` compares the complete option and mode grammar, umask,
  copied permissions, conditional execution and special bits, reference and
  reporting behavior, symlink/recursive traversal, exact metadata effects,
  root protection, diagnostics, and randomized argv.
- `chown-original.sh` runs the complete original Coreutils 9.11 chown
  regression directory with account and platform prerequisites preserved.
- `chown-complex.sh` compares the complete owner/group userspec and option
  grammar, filtered and reference changes, reporting, raw uid/gid/type/mode
  effects, symlink and recursive traversal, cycles, root protection, and
  randomized argv.
- `chroot-original.sh` runs the complete original Coreutils 9.11 chroot
  regression directory with account prerequisites preserved.
- `chroot-complex.sh` compares the complete non-permuting option grammar,
  userspec and supplementary groups, old-root checks, credential ordering,
  command boundaries, execution statuses, diagnostics, and randomized argv
  using termination-safe roots inside the disposable chroot.
- `comm-original.sh` runs the complete original Coreutils 9.11
  `tests/misc/comm.pl` regression suite against the native implementation.
- `comm-complex.sh` compares suppression columns, GNU/POSIX parsing, NUL and
  custom delimiters, totals, empty and unterminated records, binary data,
  default/forced/disabled input-order checks, file failures, stdin, and
  randomized argv.
- `cp-original.sh` runs all 66 original Coreutils 9.11 `tests/cp` entries;
  mount/race/proc/performance cases and unavailable platform prerequisites are
  explicitly classified, while every runnable case executes the native applet.
- `cp-complex.sh` compares the complete option grammar, precedence, backups,
  updates, reflink/sparse behavior, recursive symlink and hard-link policies,
  same-file protection, prompts, diagnostics, resulting trees, normalized
  hard-link groups, modes, ownership, timestamps, and randomized argv.
- `csplit-original.sh` runs all five original Coreutils 9.11 csplit regression
  files, including bounded-memory, suffix-expansion, suppress-matched, and
  `/dev/full` cleanup coverage.
- `csplit-complex.sh` compares GNU/POSIX option parsing, every flag and suffix
  conversion family, integer and BRE controls, signed offsets, ignored
  regions, finite/unbounded repeats, matched-line suppression, naming, byte
  counts, cleanup/keep effects, and randomized argv and output trees.
- `cut-original.sh` runs the complete original Coreutils 9.11 cut corpus:
  `cut.pl`, huge-range, bounded-memory, and the conditionally available
  non-UTF8 locale regression.
- `cut-complex.sh` compares every GNU cut option, list/range/complement grammar,
  byte/character/field modes, whitespace and trimmed fields, empty and
  multibyte delimiters, NUL records, UTF-8 and `-b -n`, multiple-file and
  streaming behavior, diagnostics, POSIX stopping, and randomized argv.
- `date-original.sh` runs the complete original Coreutils 9.11 date corpus,
  including Perl parser matrices, weekday handling, timezone/DST data, exact
  debug narration, references, resolution, locales, and calendar variants.
- `date-complex.sh` compares the complete option grammar and output conversion
  surface, epoch and absolute/relative parsers, timezone offsets and embedded
  TZ values, 364 DST cases, POSIX setting operands, batch/reference/resolution
  paths, exact diagnostics/debug traces, and seeded randomized argv.
- `du-original.sh` invokes all 29 original Coreutils 9.11 du regressions in a
  capability-isolated chroot. Real bind-cycle and one-filesystem cases engage;
  22 pass and seven retain explicit very-expensive, descriptor, non-root shell,
  or Python-inotify prerequisite skips, with no failures.
- `du-complex.sh` compares every option and alias, GNU/POSIX parser ordering,
  post-order traversal, device/apparent/inode accounting, hard links, sparse
  files, symlink policies, depth, signed thresholds, exclusions, NUL records,
  bind cycles, paths beyond `PATH_MAX`, input/output errors, explicit/human/SI
  scaling, large timestamps, exact diagnostics, and randomized argv.
- `env-original.sh` runs the complete original Coreutils 9.11 env regression
  directory with loader-wrapped prerequisites that do not pollute its
  environment, including the Perl split-string corpus and signal-handler tests.
- `env-complex.sh` compares every option and abbreviation, environment
  cleaning and mutation, command execution/status, argv0, chdir, the complete
  split-string quote/escape/expansion grammar, signal actions and masks,
  pinned glibc `RTMIN=34`, repeated comma lists, failed output, debug traces,
  diagnostics, and seeded randomized argv.
- `expand-original.sh` runs the complete original Coreutils 9.11 expand
  directory, including the Perl corpus, multibyte widths, and bounded-memory
  regression. Loader wrappers provide Perl and GNU `printf` with the matching
  same-architecture libraries and locale archive without polluting the tested
  process environment.
- `expand-complex.sh` compares every option and abbreviation, obsolete
  numeric syntax, cumulative tab lists, `/` and `+` continuation modes,
  initial-only and backspace behavior, cross-file state, UTF-8 display widths,
  pinned glibc-width disagreement points, invalid bytes, failed output,
  diagnostics, file errors, and seeded randomized argv.
- `expr-original.sh` runs both complete Coreutils 9.11 expr Perl suites,
  including arbitrary-precision, GNU BRE, and multibyte cases, with matching
  build headers, Perl modules, and locale-capable GNU `printf` provisioning.
- `expr-complex.sh` compares standard-option handling, the complete expression
  grammar and diagnostics, arbitrary-precision arithmetic, short circuiting,
  recursive keywords, GNU BRE behavior, configured multibyte traversal and
  collation, failed output, and seeded randomized argv.
- `fmt-original.sh` runs all five original Coreutils 9.11 fmt test groups,
  including the Perl corpus and long-line, non-space, goal, and width cases,
  with pinned build headers and explicit host Perl/AWK loader wrappers.
- `fmt-complex.sh` compares every option and abbreviation, obsolete widths,
  GNU/POSIX parser ordering, paragraph modes, prefixes, spacing, tabs, files,
  diagnostics, output failures, exact 998/999-word and 5,000/5,001-character
  flush states, whitespace/control-byte and unterminated-prefix copying, and
  seeded randomized argv. Its 32-MiB bounded-memory cases stream a 64-MiB word
  and a two-million-word paragraph through both implementations.
- `fold-original.sh` runs all six original Coreutils 9.11 fold test groups,
  including multibyte, Unicode-space, zero-width, and multiple-file cases,
  with pinned build headers, real glibc locale data, and host Perl/AWK loader
  wrappers.
- `fold-complex.sh` compares every option and abbreviation, obsolete widths,
  GNU/POSIX parser ordering, byte/character/column modes, control bytes,
  Unicode widths and separators, incomplete/invalid conversion at the 32-KiB
  read boundary, files, output failures, and seeded randomized argv. Its
  bounded-memory case streams 12 MiB of zero-width combining characters
  through both implementations under a 32-MiB virtual-memory ceiling.
- `head-original.sh` runs all five original Coreutils 9.11 head test groups,
  including descriptor position, tail elision, huge counts, and write errors,
  with pinned build headers and host Perl/AWK loader wrappers.
- `head-complex.sh` compares every documented and hidden option, obsolete
  syntax, GNU/POSIX parser ordering, saturated decimal/binary multipliers,
  positive and tail-eliding byte/record modes, NUL records, headers, repeated
  seekable and real-pipe input, sparse huge-count memory bounds, immediate and
  deferred output diagnostics, and seeded randomized argv.
- `tail-original.sh` runs all 37 original Coreutils 9.11 tail test groups with
  an existing pinned configuration header and no configure or compilation
  step. The isolated chroot reports 28 passes, 9 explicit prerequisites, and
  no failures; the skipped Perl group passes through
  `tail-original-perl.sh`. The bootstrap `strace` applet is deliberately
  hidden from GNU's tracer probe because it is not a syscall tracer.
- `tail-complex.sh` compares every documented and hidden option, obsolete and
  sticky from-start syntax, scaled counts, line/byte/NUL modes, headers,
  devices, FIFOs, descriptor/name follow, retry, PID exit, append, rotation,
  truncation, reappearance, polling fallback, diagnostics, POSIX ordering,
  directory-error continuation boundaries, and seeded randomized argv. Its
  checkpoint passes 248 deterministic, 2,000 focused randomized, and 400
  registry cases across seeds 20260827 and 314159265.
- `id-original.sh` runs all seven original Coreutils 9.11 id test groups;
  unavailable SELinux, SMACK, and GNU/Hurd prerequisites remain explicit
  skips. The minimal-image harness supplies a conventional unprivileged
  account and temporarily opens only the traversal permissions needed by the
  unchanged root-to-setgid regression, restoring every mode and account file.
- `id-complex.sh` compares every option and abbreviation, GNU/POSIX parser
  ordering, repeated and conflicting selectors, named/numeric/forced-numeric
  users, multiple-user continuation, group lists, NUL framing, overflow,
  account lookup diagnostics, a deterministic account database with more than
  ten and repeated group IDs, output failures, and seeded randomized argv.
- `install-original.sh` runs all nine original Coreutils 9.11 install test
  groups with pinned build headers and host command/loader provisioning;
  non-root and SELinux prerequisites remain explicit skips.
- `install-complex.sh` compares every option and abbreviation, GNU/POSIX
  parser ordering and error precedence, copy/compare/backup behavior,
  ownership, numeric and symbolic modes, timestamps, stripping, `-D`, `-d`,
  target directories, symlinks, sparse allocation, existing-directory mode
  masks, output failures, diagnostics, filesystem effects, and seeded argv.
- `join-original.sh` runs the complete Coreutils 9.11 Perl vector corpus and
  UTF-8 separator regression with pinned build headers, glibc locale data,
  and host Perl/loader provisioning; both groups pass without skips.
- `join-complex.sh` compares every option and abbreviation, GNU operand
  permutation and ambiguous `-j`/`-o` forms, field and record separators,
  duplicate-key products, unpaired lines, empty filling, auto formats,
  headers, case folding, NUL records, streaming order diagnostics, input
  failures, `/dev/full`, a 500,000-record-per-input 32-MiB bounded-memory
  gate, and seeded randomized argv.
- `ln-original.sh` runs all 10 original Coreutils 9.11 ln regression groups.
- `ln-complex.sh` compares every option and abbreviation, GNU/POSIX parser
  ordering and error precedence, hard and symbolic links, logical/physical
  symlink handling, relative targets, interactive/forced replacement, backup
  policies, arbitrary-width versions, `NAME_MAX` suffix truncation,
  target-directory forms beyond `PATH_MAX`, output failures, diagnostics,
  filesystem effects, and seeded randomized argv.
- `mv-original.sh` runs all 46 original Coreutils 9.11 mv regression groups;
  unavailable account, terminal, ACL, case-insensitive-filesystem, ext2, and
  privilege prerequisites remain explicit skips.
- `mv-complex.sh` compares every option and abbreviation, GNU/POSIX parser
  ordering and diagnostic precedence, rename/exchange/no-copy modes,
  interactive/no-clobber/update selection, backup policies, directory and
  self-move handling, early atomic rename ordering, arbitrary-width and
  `NAME_MAX` backups, descriptor-relative long target paths, output failures,
  cross-filesystem metadata/sparse/hard-link/symlink/FIFO copying and cleanup,
  filesystem effects, and seeded randomized argv.
- `nl-original.sh` runs all three original Coreutils 9.11 nl regression
  groups, including UTF-8 section delimiters and multiple-file continuation.
- `nl-complex.sh` compares every option and abbreviation, GNU/POSIX parser
  ordering and accumulated error precedence, header/body/footer numbering,
  BRE selection, formats, signed arithmetic and overflow, blank grouping,
  logical sections (including the empty-delimiter transition), arbitrary
  delimiters, files, diagnostics, help/version/data output failures, bounded
  streaming memory, and seeded argv.
- `paste-original.sh` runs both original Coreutils 9.11 paste regression
  groups, including the Perl vector corpus and multibyte delimiter suite.
- `paste-complex.sh` compares every option and abbreviation, GNU/POSIX parser
  ordering, parallel/serial and error precedence, uneven and unterminated
  records, repeated stdin, delimiter escapes/cycles, multibyte and NUL records,
  diagnostics, help/version/data output failures, bounded streaming memory,
  and seeded randomized argv.
- `pinky-complex.sh` compares the full short/long option surface, clustered and
  abbreviated options, account lookup, GECOS expansion, home/shell and
  project/plan omission, large-plan streaming, redirected formatting order,
  diagnostics, output failures, and seeded randomized argv. It installs its
  synthetic account only inside the disposable chroot and restores the account
  database on every exit.
- `printf-original.sh` runs all seven original Coreutils 9.11 printf regression
  groups, including the Perl vector corpus, indexed operands, multibyte
  character constants, Unicode escapes, and shell quoting.
- `printf-complex.sh` compares the complete command-line option distinction,
  every conversion/flag/width/precision family, format reuse, indexed and
  sequential argument interaction, numeric boundaries and diagnostics,
  binary128 long-double decimal/hexadecimal boundaries, streaming fields,
  escapes, `%b`, `%q`, C/UTF-8 locale behavior, malformed directives, output
  failures, and seeded randomized format/argument grammars.
- `seq-original.sh` runs the complete original Coreutils 9.11 seq regression
  directory. Its long-double/glibc C-probe prerequisite is reported explicitly
  as a skip while `$CC` remains unavailable, so the gate performs no C
  compilation.
- `seq-complex.sh` compares all options and abbreviations, parser stopping and
  precedence, signed directions, fixed/scientific/hex inputs, equal width,
  separators, every floating conversion, long-double stepping and rounding,
  binary128 values beyond 2^53 and through `1e4000`, precision beyond 100,000,
  arbitrary-length integers, diagnostics, output failures, fixed-buffer
  five-million-number streaming, and seeded randomized argv.
- `shred-original.sh` runs all four original Coreutils 9.11 shred regression
  groups, preserving explicit privilege prerequisites as skips.
- `shred-complex.sh` compares every option and abbreviation, numeric/suffix
  grammars, exact and block-rounded sizes, the GNU pass scheduler and fixed
  patterns, deterministic random sources, zero fills, removal modes and name
  obfuscation, three-byte phase across the 60-KiB boundary, file types,
  diagnostics and write offsets, output failures, effects, and seeded
  randomized argv.
- `shuf-original.sh` runs both original Coreutils 9.11 shuf regressions,
  preserving the explicit expensive/Valgrind prerequisite as a skip.
- `shuf-complex.sh` compares every option and abbreviation, getopt ordering,
  range/count boundaries, newline and NUL records, dense and sparse GNU
  permutations, repeat/output behavior, deterministic random sources,
  random-source exhaustion, output failures, the bounded large-input reservoir
  path and its final EOF random choice, and seeded argv.
- `tac-original.sh` runs all three original Coreutils 9.11 shell regressions,
  including the deliberately full tmpfs continuation case;
  `tac-original-perl.sh` runs the upstream Perl vector corpus on the host.
- `tac-complex.sh` compares all options and abbreviations, multi-file and stdin
  continuation, arbitrary literal and NUL separators, before/after ownership,
  GNU regex syntax and backward matching, embedded-NUL regex input, anchors,
  seek-buffer boundary crossings, oversized records and separators, actual
  pipe/tempfile states, invalid-TMPDIR fallback, diagnostics, and seeded argv.
- `test-original.sh` runs all four original Coreutils 9.11 `test` regression
  groups with the two Perl corpora supplied by `test-original-perl.sh`; the
  root-inapplicable permission prerequisite remains an explicit skip. Existing
  pinned configuration headers are reused with no configure or compilation
  step.
- `test-complex.sh` compares the `test` and `[` spellings across the POSIX
  argument-count rules, GNU precedence grammar, arbitrary integers, `-l`, all
  string/file operators and primaries, nanosecond timestamps, effective access,
  bracket help/version/termination, close-stdout failures, exact diagnostics,
  and seeded expressions.
- `timeout-original.sh` runs the complete original Coreutils 9.11 timeout
  shell regression directory and retains the process-group prerequisite as an
  explicit skip; `timeout-original-perl.sh` runs the upstream blocked-signal
  regression with host Perl.
- `timeout-complex.sh` compares every option and abbreviation, duration and
  signal grammar, foreground and process-group behavior, signal escalation,
  status preservation, exec failures, core-dump reporting, diagnostics, and
  seeded randomized argv. Every differential invocation has a 30-second
  watchdog in addition to the suite-level limit.
- `touch-original.sh` runs the complete original Coreutils 9.11 touch
  regression directory and retains privilege/platform prerequisites as
  explicit skips.
- `touch-complex.sh` compares every option and abbreviation, timestamp and
  flexible-date grammars, reference-relative nanoseconds, selected-field
  preservation, creation, symlink/no-follow effects, obsolete syntax,
  diagnostics, metadata snapshots, and seeded randomized argv.
- `tsort-original.sh` runs every vector in the complete original Coreutils
  9.11 `tests/misc/tsort.pl` suite; `tsort-original-perl.sh` supplies the host
  Perl runner when the isolated production chroot has no Perl interpreter.
- `tsort-complex.sh` compares every option, abbreviation, cluster, permutation,
  and POSIX stopping rule; exact byte tokenization; lexical and FIFO queue
  ordering; duplicate and self relations; long labels and graphs; cycle
  discovery, reporting, and edge removal; diagnostics; and seeded randomized
  graph/argv combinations.
- `unexpand-original.sh` runs the complete Coreutils 9.11 unexpand regression
  directory and proves the bounded-memory group in the isolated chroot;
  `unexpand-original-perl.sh` and `unexpand-original-mb.sh` run the Perl and
  UTF-8 groups on the host when those chroot prerequisites are unavailable.
- `unexpand-complex.sh` compares every option, abbreviation, cluster, legacy
  numeric form, tab-list and `/`/`+` extension; exact leading/all-line blank
  conversion, backspaces, arbitrary bytes, file-boundary state, read/write
  errors, buffer boundaries, POSIX ordering, and seeded randomized argv/input.
- `uniq-original.sh` runs the complete Coreutils 9.11 uniq regression
  directory, including the bounded large-field and collation groups;
  `uniq-original-perl.sh` supplies the complete host Perl corpus when the
  isolated chroot has no Perl interpreter.
- `uniq-complex.sh` compares every option, abbreviation, cluster, optional and
  required argument, obsolete numeric form, output-selection and grouping
  interaction, count padding, field/character key, NUL and arbitrary-byte
  record, input/output ordering, error, POSIX-order, and seeded fuzz behavior.
- `wc-original.sh` runs all eight Coreutils 9.11 wc regression programs,
  including files0, totals, sparse/proc files, CPU dispatch, and atomic output;
  `wc-original-perl.sh` supplies both complete Perl corpora when the isolated
  production chroot has no Perl interpreter.
- `wc-complex.sh` compares every option and abbreviation, count selection and
  order, multibyte and malformed input, display widths, files0 lists, totals,
  sparse operands, diagnostics, POSIX ordering, and seeded arbitrary bytes. Its
  checkpoint evidence adds 136 deterministic, 2,000 focused randomized, and
  400 registry-grammar comparisons across seeds 20260827 and 314159265. The
  full AArch64-musl registry and focused ARMv7-musl artifact are static and
  stripped; clean build and upstream traces contain no C-family source
  argument or C compilation.
- `who-complex.sh` compares every option and abbreviation, short clusters,
  heading-column interactions, quick-mode precedence, operand arity and POSIX
  stopping, every Linux utmp record type, explicit file forms, live-PID
  filtering, terminal path parsing, hostname lookup, Linux boot-time synthesis,
  locale formatting, output failures, diagnostics, and seeded randomized argv
  combinations. Coreutils 9.11 has no dedicated upstream `who` regression
  program to wrap separately.
- `cksum-original.sh` transcribes all seven Coreutils 9.11 `tests/cksum`
  programs, covering every digest engine, block boundary, raw/base64 format,
  mixed checksum list, SHA2 legacy tag, malformed record, and verify mode.
- `cksum-complex.sh` compares the complete option/abbreviation/cluster grammar,
  algorithm and length transitions, tagged/untagged/raw/base64 formats,
  filename escaping, verification controls, diagnostic precedence, GNU
  permutation, POSIX stopping, and seeded conflicting argv combinations.
- `digest-sum-original.sh` differentially transcribes the Coreutils 9.11
  md5sum and SHA checksum vectors, padding boundaries, BSD/tagged records,
  newline/escaped filenames, and common verification regressions for all six
  standalone digest frontends.
- `digest-sum-complex.sh` compares every short flag and cluster, every long
  option and prefix, semantic conflicts, output/check modes, unusual operands,
  GNU permutation, POSIX stopping, and 200 seeded argv combinations per
  command for md5sum and the five SHA frontends.
- `factor-original.sh` transcribes the Coreutils 9.11 factor vectors, including
  historical Pollard-rho regressions, 128/256-bit boundaries, exponent mode,
  invalid continuation, and embedded-NUL stdin records.
- `factor-complex.sh` compares the complete public and developer option
  grammar, option permutation and POSIX stopping, arbitrary-precision
  products, diagnostic ordering, stdin mode, and seeded argv combinations.
- `tr-original.sh` transcribes both Coreutils 9.11 tr suites, covering every
  set construct, class conversion/alignment, arbitrary bytes, historical
  repeat/complement regressions, and exact validation diagnostics;
  `tr-original-shell.sh` and `tr-original-perl.sh` also run the two unchanged
  upstream programs with compilation disabled.
- `tr-complex.sh` compares every short option and cluster, every long option
  and prefix, hidden AIX mode, operand stopping/arity, the full C-locale set
  grammar, all-byte streaming, interactions, and seeded argv combinations.
- `split-original.sh` runs all sixteen unchanged Coreutils 9.11 `tests/split`
  programs, including line/byte/chunk modes, suffixes, separators, filters,
  descriptor pressure, sparse and procfs input, finite-TMPDIR `/dev/zero`,
  `/dev/full`, input protection, and non-UTF-8 filesystem effects.
- `split-complex.sh` compares every public and developer option, long prefix,
  obsolete numeric form, all six split modes and extraction grammars, suffix
  alphabets/starts, filters, GNU/POSIX operand ordering, and seeded argv/effect
  combinations.
- `stat-original.sh` runs all seven unchanged Coreutils 9.11 `tests/stat`
  programs: format, hyphen, nanosecond, printf, slash, birth-time, and mount
  behavior. The Perl program is mandatory; prerequisite skips are reported.
- `stat-complex.sh` compares every public option and prefix, cache policy,
  GNU/POSIX ordering, file and filesystem directives, printf flag/width/
  precision interactions, negative-epoch rounding, escapes, modifiers,
  devices, mount walking, target statfs IDs, close-output failures, and 1,000
  seeded argv plus 1,000 generated format-grammar combinations.
- `od-original.sh` runs the complete original Coreutils 9.11 `tests/od`
  directory against the native implementation.
- `od-complex.sh` compares every public and obsolete option, unique long
  prefixes, GNU/POSIX ordering, every integer and floating representation,
  endian conversion, field alignment, strings, duplicate suppression,
  trailers, traditional offsets/pseudo addresses, bounded special streams,
  diagnostics, and seeded randomized argv.
- `ptx-original.sh` runs the complete original Coreutils 9.11 `tests/ptx`
  directory against the native implementation.
- `ptx-complex.sh` compares every public option, long abbreviations,
  GNU/POSIX ordering, traditional output files, sentence/word regexes and
  backreferences, break/ignore/only tables, references, context wrapping,
  truncation, dumb/roff/TeX formats, diagnostics, trees, and seeded argv.
- `df-original.sh` runs all 14 original Coreutils 9.11 `tests/df` families,
  with unavailable preload, loop-device, rootfs-table, and configured
  non-root-shell prerequisites reported explicitly. The sync regression runs with traced,
  injected syscall success so it cannot trigger host-wide disk writeback.
- `df-complex.sh` compares every public and compatibility option, block-size
  environment precedence, fixed/human/SI/inode/POSIX/custom-field tables,
  mount filters and duplicate/overmount precedence, totals, live and
  signed/unknown statvfs values, multibyte/control output, write failures,
  diagnostics, safe sync ordering, and seeded argv.
- `sort-original.sh` runs the complete expanded Coreutils 9.11 `sort.pl`,
  `sort-files0-from.pl`, and `sort-merge.pl` corpora and every original shell
  regression: 15 runnable programs pass, 11 genuine upstream prerequisites
  skip explicitly, and none fail.
- `sort-complex.sh` compares the complete public and compatibility option
  grammar, modern and historical keys, every ordering mode, transforms,
  stable/unique/check/merge behavior, NUL records, files0, output and resource
  controls, diagnostics, filesystem effects, and seeded randomized argv.
- `fuzz-coreutils-options.sh` uses per-command grammars and a stable LCG.  It
  generates repeated/conflicting flags, short clusters, long abbreviations,
  attached and separate option arguments, option permutation, `--`, invalid
  spellings, empty operands, whitespace, newlines, and dash-prefixed operands.
- `fuzz-all-coreutils-options.sh` derives terminating option tokens from the
  pinned GNU help output and compares randomized repeated/conflicting option
  combinations for a selected command or every not-yet-grammar-owned command.
- `scripts/test-gnu-coreutils.sh` compares status, stdout, stderr, and optional
  resulting fixture trees byte-for-byte.  Endless output is compared through
  an identical bounded prefix.

The completed native checkpoint contains all 109 GNU Coreutils commands; the
grammar audit is 109/109 with no missing-command or missing-option allowlist.
The registry contributes 10,900 generated comparisons per 100-iteration seed.
The shared `arch`/`uname` suites add 65 deterministic, 4,000 focused, and 800
registry-grammar comparisons across seeds 20260827 and 314159265. `sleep` adds 47
deterministic, 2,000 focused randomized, and 400 registry-grammar comparisons
across seeds 20260827 and 314159265. `rmdir`
adds 46 deterministic and 1,000 randomized filesystem-aware comparisons for
seed 20260825.
`nice` independently passes 41 deterministic and 1,000 randomized cases for
seed 20260825, including output and exec effects. Their
upstream original corpora report 2/2 nice, 4/4 rmdir, and 1/1 sleep regressions
passing with no skips or failures.
`readlink` adds 40 deterministic parser/suffix/symlink/output comparisons and
1,000 operand-aware randomized comparisons for seed 20260825. All eight
unchanged upstream `tests/readlink` programs pass. `mkfifo` adds 282
metadata-aware deterministic and close-stdout comparisons plus 1,000
randomized flag/operand comparisons for seed 20260825; its applicable original
restrictive-umask regression passes.
`du` adds 113 deterministic comparisons, 400 focused randomized comparisons,
400 registry-grammar comparisons across seeds 20260823 and 424242, and three
focused Rust tests. All 29 original programs are invoked: 22 pass and seven
retain explicit very-expensive, descriptor, non-root shell, or inotify
prerequisite skips, with no failures.
`env` adds 126 deterministic comparisons, 400 focused randomized comparisons,
400 registry-grammar comparisons across seeds 20260823 and 424242, and three
focused Rust tests. Its complete original upstream directory passes all five
programs with no skips or failures.
`expand` adds 95 deterministic comparisons, 400 focused randomized
comparisons, 400 registry-grammar comparisons across seeds 20260827 and
314159265, and three focused Rust tests. Its complete original upstream
directory passes all three tests with no skips or failures. The configured
glibc UTF-8 width table also passes an exhaustive 1,111,936-scalar
differential; representative table classes remain in the permanent suite.
`expr` adds 88 deterministic comparisons, 400 focused randomized comparisons,
400 registry-grammar comparisons across seeds 20260827 and 314159265, and
three focused Rust tests. Both complete original upstream Perl suites pass
with no skips or failures.
`fmt` adds 113 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. All 5 original upstream test groups pass with no skips or failures.
`fold` adds 123 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. All 6 original upstream test groups pass with no skips or failures.
`head` adds 148 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. All 5 original upstream test groups pass with no skips or failures.
`id` adds 136 deterministic comparisons, 2,000 focused randomized comparisons,
and 400 registry-grammar comparisons across seeds 20260827 and 314159265. Its
original upstream corpus reports 3 runnable passes, 4 explicit
SELinux/SMACK/Hurd prerequisite skips, and no failures.
`install` adds 109 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Its complete original upstream directory reports 6 runnable passes,
3 explicit root/SELinux prerequisite skips, and no failures.
`join` adds 114 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Its complete original Perl and UTF-8 test groups both pass without
skips or failures; its permanent large-input gate proves bounded streaming
under a 32-MiB virtual-memory limit.
`ln` adds 118 deterministic comparisons, 2,000 focused randomized comparisons,
and 400 registry-grammar comparisons across seeds 20260827 and 314159265. All 10
original upstream test groups pass without skips or failures.
`mv` adds 105 deterministic comparisons, 2,000 focused randomized comparisons,
and 400 registry-grammar comparisons across seeds 20260827 and 314159265. Its
complete original directory reports 33 runnable passes, 13 explicit account,
terminal, ACL, filesystem, or privilege prerequisite skips, and no failures.
`nl` adds 126 deterministic comparisons, 2,000 focused randomized comparisons,
and 400 registry-grammar comparisons across seeds 20260827 and 314159265. All
3 original upstream test groups pass without skips or failures; its permanent
31.5-MiB input gate completes under a 24-MiB virtual-memory limit.
`paste` adds 111 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Both original upstream test groups pass without skips or failures;
its permanent 35-MiB input gate completes under a 24-MiB virtual-memory limit.
`pinky` adds 46 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Coreutils 9.11 has no command-specific original regression file;
its permanent 35-MiB plan gate completes under a 24-MiB virtual-memory limit.
`printf` adds 179 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. All seven original upstream test groups pass without skips or
failures, including the low-memory pipe regression; its permanent 35-million-
digit precision gate completes under a 24-MiB virtual-memory limit.
`seq` adds 138 deterministic comparisons, 2,000 focused randomized comparisons,
and 400 registry-grammar comparisons across seeds 20260827 and 314159265. Its
original upstream directory reports 6 runnable passes, 1 explicit long-double
C-probe prerequisite skip, and no failures; the probe does not compile because
`$CC` is intentionally unavailable. Its permanent five-million-number stream
produces more than 38 MiB under a 24-MiB virtual-memory limit.
`shred` adds 123 deterministic comparisons, 2,000 focused randomized effect/
tree comparisons, and 400 registry-grammar comparisons across seeds 20260827
and 314159265. Its original upstream directory reports 3 runnable passes, 1
explicit non-root prerequisite skip, and no failures. The source-matched GNU
9.11 oracle is an existing prebuilt test artifact; this checkpoint performs no
C compilation.
`shuf` adds 125 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Its original upstream directory reports 1 runnable pass, 1 explicit
expensive-test prerequisite skip, and no failures. Its permanent 700,000-
record, 8.4-MiB reservoir gate completes under a 24-MiB virtual-memory limit.
`sleep` adds 47 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Its unchanged upstream regression passes without a prerequisite
skip. The full AArch64-musl registry and focused ARMv7-musl artifact are static
and stripped; the clean ARMv7 build trace contains no C-family or assembly
source argument and no compiler `-c` invocation.
`tac` adds 102 deterministic comparisons and 2,000 focused randomized
comparisons plus 400 registry comparisons across seeds 20260827 and 314159265.
All four original upstream groups pass: three shell programs in the isolated
chroot (including the full-tmpfs continuation regression) and the complete
Perl vector corpus through the host wrapper. The full AArch64-musl registry and
focused ARMv7-musl artifact are static and stripped; clean ARMv7 and upstream
traces contain no C-family source or C compiler invocation.
`test` and `[` add 151 deterministic comparisons, 4,000 focused randomized
comparisons, and 800 registry comparisons across seeds 20260827 and 314159265.
Both original Perl corpora and the runnable shell group pass; the
root-inapplicable permission group skips explicitly, with no failures.
`timeout` adds 155 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265. Four original shell groups and the host-Perl blocked-signal group
pass; one process-group prerequisite skips explicitly, with no failures.
`touch` adds 89 deterministic metadata-aware comparisons, 2,000 focused
randomized comparisons, and 400 registry-grammar/tree comparisons across seeds
20260827 and 314159265. Its complete original upstream directory reports 11
runnable passes, 4 explicit privilege/platform prerequisite skips, and no
failures. The full AArch64-musl registry and focused ARMv7-musl artifact are
static and stripped; clean ARMv7 and upstream traces contain no C-family source
argument or C compilation.
`tsort` adds 74 deterministic parser/graph/cycle/byte/output comparisons, 2,000
focused randomized graph-and-argv comparisons, and 200 registry-grammar
comparisons per seed across seeds 20260827 and 314159265. All 10 original
upstream Perl vectors pass without skips or failures. The full AArch64-musl
registry and focused ARMv7-musl artifact are static and stripped; clean build
and upstream traces contain no C-family source argument or C compilation.
`unexpand` adds 122 deterministic parser/tab-stop/stream/multibyte/output
comparisons, 2,000 focused randomized argv/input comparisons, and 200
registry-grammar comparisons per seed across seeds 20260827 and 314159265. All
3 original upstream groups pass without skips or failures. The full
AArch64-musl registry and focused ARMv7-musl artifact are static and stripped;
clean build and upstream traces contain no C-family source argument or C
compilation.
`uniq` adds 177 deterministic parser/group/key/record/multibyte/I/O
comparisons, 2,000 focused randomized argv/input comparisons, and 200
registry-grammar comparisons per seed across seeds 20260827 and 314159265. All
3 original upstream test programs pass without skips or failures. The full
AArch64-musl registry and focused ARMv7-musl artifact are static and stripped;
clean build and upstream traces contain no C-family source argument or C
compilation.
`wc` adds 136 deterministic parser/count/locale/list/total/CPU/I/O comparisons,
2,000 focused randomized argv/input comparisons, and 400 registry-grammar
comparisons across seeds 20260827 and 314159265. All 8 upstream programs pass.
`who` adds 235 deterministic parser/heading/quick/operand/record/terminal/DNS/
locale/boot-time/output comparisons, 2,000 focused randomized argv comparisons,
and 200 registry-grammar comparisons across seeds 20260824 and 314159265.
Coreutils 9.11 has no dedicated upstream `who` regression program.
`cksum` adds 235 deterministic parser/algorithm/format/check comparisons, 400
focused randomized argv comparisons, and 200 registry-grammar comparisons
across seeds 20260824 and 314159265. Its 260-case transcription covers all
seven upstream checksum regression programs without skips or failures.
The standalone `md5sum`, `sha1sum`, `sha224sum`, `sha256sum`, `sha384sum`, and
`sha512sum` frontends add 768 deterministic parser/format/check comparisons,
2,400 focused randomized comparisons, and 1,200 registry comparisons across
the recorded seeds. Their 186-case upstream-derived vector and verification
suite passes without skips or failures.
`factor` adds 48 deterministic integer/parser/debug comparisons, 400 focused
randomized comparisons, and 200 registry comparisons across the recorded
seeds. Its 51-case upstream-derived suite covers the historical large-number,
arbitrary-precision, exponent, invalid-input, and embedded-NUL regressions.
`tr` adds 151 deterministic option/set/byte-stream/error comparisons, 2,000
focused randomized comparisons, and 400 registry comparisons across seeds
20260827 and 314159265. Its 81-case upstream-derived suite and both unchanged
upstream programs pass without skips or failures. The full AArch64-musl
registry and focused ARMv7-musl artifact are static and stripped; clean ARMv7,
shell, and Perl traces contain no C-family source argument or C compilation.
`split` adds 192 deterministic parser/mode/suffix/filter/effect/output
comparisons, including finite-stdin `-n l/2` and permuted obsolete numeric
option grouping, plus 2,000 focused randomized and 400 registry-tree
comparisons across seeds 20260827 and 314159265. Fifteen unchanged upstream
programs pass; `l-chunk-root.sh` explicitly skips for insufficient mount/ext2
support. The full AArch64-musl registry and focused ARMv7-musl artifact are
static and stripped; the clean ARMv7 build trace contains no C-family or
assembly source argument and no compiler `-c` invocation.
`stat` adds 69 deterministic parser/format/cache/filesystem/mount/write
comparisons, 2,000 randomized argv comparisons, 2,000 randomized format-
grammar comparisons, and 400 registry comparisons across seeds 20260827 and
314159265. All seven unchanged upstream programs pass without prerequisite
skips or failures, including the original printf and mount regressions. The
full AArch64-musl registry and focused ARMv7-musl artifact are static and
stripped; the clean ARMv7 build trace contains no C-family or assembly source
argument and no compiler `-c` invocation.
`stty` adds 110 deterministic PTY/parser/mode/control/speed/device/debug/locale/
output comparisons and 2,000 randomized setting combinations across seeds
20260827 and 314159265. Four unchanged upstream programs pass; `bad-speed.sh`
reports the explicit no-C-compilation prerequisite skip. Another 400
registry-grammar cases pass across the same seeds. The full AArch64-musl
registry and focused ARMv7-musl artifact are static and stripped; clean applet
and Rust PTY traces contain no C-family source or compiler `-c` invocation.
`sum` adds 25 deterministic parser/checksum/operand comparisons, 2,000 focused
randomized comparisons, and 400 registry comparisons across seeds 20260827 and
314159265. Both unchanged upstream regressions pass without skips, including
the greater-than-2^32 System V byte-sum vectors. The full AArch64-musl registry
and focused ARMv7-musl artifact are static and stripped; clean ARMv7 and
upstream traces contain no C-family source or C compiler invocation.
`sync` adds 44 deterministic parser/descriptor/filesystem/write comparisons,
2,000 focused randomized comparisons, and 400 registry comparisons across
seeds 20260827 and 314159265. The unchanged upstream regression passes without
skips. The full AArch64-musl registry and focused ARMv7-musl artifact are static
and stripped; clean ARMv7 and upstream traces contain no C-family source or C
compiler invocation.
`od` adds 90 deterministic parser/format/endian/string/stream comparisons, 384
focused randomized comparisons, and 200 registry comparisons across the
recorded seeds. Its complete original directory reports 7 runnable passes, 1
explicit very-expensive prerequisite skip, and no failures.
`ptx` adds 102 deterministic parser/regex/table/reference/layout/format/effect
comparisons, 384 focused randomized comparisons, and 200 registry comparisons
across the recorded seeds. Its complete original directory reports 2 runnable
passes, no skips, and no failures.
`df` adds 114 deterministic parser/block/environment/layout/filter/total/statvfs/
mount-state/write comparisons, 384 focused randomized comparisons, and 400
registry comparisons across the recorded seeds. Its complete original
directory reports 7 runnable passes, 7 explicit prerequisite skips, and no
failures. Three focused Rust signed/unknown state tests also pass.
`mknod` adds 258 metadata-aware deterministic comparisons and 1,000 randomized
comparisons for seed 20260825, including node type, mode, complete device
number encoding, `NODEV`, and close-stdout; its applicable original regression
passes.
`mktemp` adds 117 normalized deterministic comparisons and 1,000 randomized
comparisons for seed 20260825, including pathname shape, `filenamecat` roots,
type, permissions, dry-run effects, suffixes, TMPDIR, and write cleanup.  All
four original upstream programs pass, including injected `getrandom=ENOSYS`.
`nohup` adds 49 deterministic PTY/descriptor/effect comparisons and 1,000
randomized command-line/terminal comparisons for seed 20260825, including
stdout/stderr failures and both internal-failure modes, in addition to its
complete original upstream shell regression.
`pathchk` adds 54 deterministic parser/byte/limit/topology/output comparisons
and 1,000 randomized argv comparisons for seed 20260825; its unchanged
unprivileged upstream regression passes with no skips.
`kill` adds 48 deterministic signal-table/parser/process-effect comparisons
and 400 safe randomized comparisons across those seeds, in addition to the
complete original upstream shell regression.
`mkdir` adds 615 deterministic metadata/mode/parser/path/output comparisons
and 1,000 randomized flag/operand comparisons for seed 20260825. Its safe
original upstream set reports 9 passes and 6 explicitly named platform skips;
the loop-mount test is reserved for execution in a private mount namespace.
The separate unprivileged suite proves all three unreadable-CWD/fork and
restoration outcomes from upstream `p-3.sh`.
`realpath` adds 40 deterministic parser/path-graph comparisons and 1,000
seeded option/path comparisons for seed 20260825, and passes its complete
original upstream regression against the same translated canonicalizer.
`truncate` adds 73 deterministic parser/signed-size/reference/block/effect
comparisons, 2,000 filesystem-aware randomized comparisons, and 400 registry
comparisons across seeds 20260827 and 314159265. Eight original upstream
regressions pass and two prerequisite-driven tests skip. The full AArch64-musl
registry and focused ARMv7-musl artifact are static and stripped; clean ARMv7
and upstream traces contain no C-family source argument or C compilation.
`tee` adds 32 deterministic parser/binary-input/append/effect comparisons,
2,000 filesystem-aware randomized comparisons, and 400 registry cases across
seeds 20260827 and 314159265. Both complete upstream regressions pass without
skips.
`uptime` adds 21 deterministic parser/utmp/dynamic-output/POSIX comparisons,
400 randomized argument comparisons across those seeds, 200 registry-grammar
cases, and 100 terminating all-option cases. Dynamic normalization is limited
to current clock and load-average values.
`runcon` adds 45 deterministic parser/context/diagnostic comparisons and 400
randomized argv comparisons across those seeds, plus 200 registry-grammar and
100 terminating all-option cases. Its original no-reorder regression passes;
the original compute test reports the expected no-policy skip.
`rm` adds 86 deterministic parser/traversal/prompt/effect comparisons and 400
randomized flag/operand/input/POSIX comparisons across those seeds, plus 200
registry-grammar and 100 generated all-option cases. Its safe original
regression set reports 24 passes, 22 platform/expense skips, and no failures;
two mount-changing tests remain reserved for a private mount namespace.
`cat` adds 71 deterministic parser/binary/buffer/state/effect comparisons and
400 randomized argv/input comparisons across those seeds, plus 200
registry-grammar and 100 generated all-option cases. Four original upstream
regressions pass and the splice regression reports its expected platform
skip.
`chcon` adds 69 deterministic parser/traversal/context/raw-xattr/effect
comparisons and 400 randomized argv comparisons across those seeds, plus 200
registry-grammar and 100 generated all-option cases. Its unconditional
original upstream regression passes and the active-SELinux regression reports
its expected platform skip.
`chgrp` adds 91 deterministic parser/userspec/filter/reporting/traversal/
metadata-effect comparisons and 400 randomized argv comparisons across those
seeds, plus 200 registry-grammar and 100 generated all-option cases. Its
original regression directory reports one runnable pass, six account/platform
skips, and no failures.
`chmod` adds 130 deterministic parser/mode/umask/reference/reporting/traversal/
metadata-effect comparisons and 400 randomized argv comparisons across those
seeds, plus 200 registry-grammar and 100 generated all-option cases. Its
complete original regression directory reports 12 runnable passes, three
platform/account skips, and no failures.
`chown` adds 109 deterministic parser/userspec/filter/reference/reporting/
traversal/metadata-effect comparisons and 400 randomized argv comparisons
across those seeds, plus 200 registry-grammar and 100 generated all-option
cases. Its original regression directory reports one runnable pass, three
account/platform skips, and no failures. Its native engine is shared with
`chgrp` to keep traversal and race-resistant update logic deduplicated.
`chroot` adds 69 deterministic parser/root/userspec/group/credential/exec
comparisons and 400 safe randomized argv comparisons across those seeds, plus
200 registry-grammar and 100 generated all-option cases. Its original failure
regression passes; the credential regression reports its expected
minimal-account-database skip.
`comm` adds 67 deterministic parser/record/delimiter/total/order/file/stdin
comparisons and 400 randomized argv comparisons across those seeds, plus 200
registry-grammar and 100 generated all-option cases. The complete original
`tests/misc/comm.pl` regression suite passes.
`cp` adds 87 deterministic parser/precedence/backup/update/reflink/sparse/
traversal/link/metadata/effect comparisons and 400 randomized argv/input/POSIX
comparisons across those seeds, plus 200 registry-grammar and 100 generated
all-option cases. Its 66-entry original corpus reports 40 runnable passes, 26
explicit safety/platform/prerequisite skips, and no failures.
`csplit` adds 118 deterministic parser/control/offset/repeat/suffix/cleanup/
effect comparisons and 400 randomized argv/POSIX comparisons across those
seeds, plus 200 registry-grammar and 100 generated all-option cases. All five
original csplit regression files pass, including the 2.5-million-line heap
bound and `/dev/full` cleanup.
`cut` adds 232 deterministic parser/range/mode/record/multibyte/streaming
comparisons and 400 randomized argv/POSIX comparisons across those seeds,
plus 200 registry-grammar cases. Its original `cut.pl`, huge-range, and
bounded-memory regressions pass; only the unavailable non-UTF8 locale fixture
is explicitly skipped.
`date` adds 555 deterministic parser/formatter/timezone/DST/reference/batch/
resolution/debug comparisons and 400 focused randomized argv comparisons
across seeds 20260823 and 424242, plus 200 registry-grammar cases across those
seeds. Its original corpus reports 8 runnable passes, 4 unavailable locale or
calendar-data skips, and no failures; the runnable set includes 364 DST cases
and byte-identical parser debug narration.
The codec
family additionally has 452 encode/decode payload-boundary comparisons and
160 malformed-stream comparisons covering every `basenc` alphabet. `b2sum`
adds 316 block-boundary, digest-length, special-filename, check-list, POSIX,
stream-error, and output comparisons plus 2,000 seeded all-option comparisons
across seeds 20260824 and 314159265. Its 13-case upstream regression
translation passes without skips. `stdbuf`
cases cover all streams, command-stop parsing, SI/IEC suffix normalization,
allocation failures, preload execution, and 126/127/child status propagation.
`dircolors` cases cover its complete built-in database, shell-specific quoting,
TERM/COLORTERM glob filters, terminal-styled help, and malformed input records.
`numfmt` adds 132 deterministic comparisons, 2,000 focused randomized
comparisons, and 400 registry-grammar comparisons across seeds 20260827 and
314159265, and passes its complete original upstream suite. Its fixed-decimal
path preserves the pinned AArch64 oracle's 33-digit long-double range,
including integers beyond 2^53, unit multiplication/division, all rounding
modes, SI/IEC/IEC-i scaling, complex fields and delimiters, padding, formats,
headers, invalid modes, and NUL-terminated records. Its permanent 35-MiB input
gate completes under a 24-MiB virtual-memory limit.
`sort` adds 74 deterministic parser/key/order/merge/check/record/compression/
resource/effect comparisons, 400 focused randomized comparisons, and 400
registry-grammar/tree comparisons across seeds 20260824 and 314159265. Its
complete expanded Perl corpora and all runnable original shell regressions
pass; the wrapper reports 15 runnable passes, 11 explicit upstream
prerequisite skips, and no failures.
`dd` adds 81 deterministic parser/numeric/conversion/reblocking/seek/sparse/
direct/cache/status/effect comparisons, 400 focused randomized comparisons,
and 400 registry-grammar/tree comparisons across the same seeds. Its complete
unchanged upstream directory reports 19 runnable passes, three explicit
prerequisite skips (two static `LD_PRELOAD` boundaries and one unmounted-
`/proc` block-device probe), and no failures. The no-allocation program uses
an identical retained shell parent for its baseline and measurement because
the static native image's VM floor is lower than the test shell's.

Path-reporting commands can request `RBOX_GNU_SAME_CWD=1`; adding
`RBOX_GNU_LOGICAL_CWD=1` supplies both programs the same real symlink in `PWD`.
The modes are deliberately incompatible with result-tree comparison, which
requires independent fixture copies.
`RBOX_GNU_POSIXLY_CORRECT=1` supplies that environment setting identically to
both programs for commands whose parsing or output changes under POSIX mode.
`RBOX_GNU_SHELL`, `RBOX_GNU_TERM`, and `RBOX_GNU_COLORTERM` likewise provide
isolated, identical environment values for shell- and terminal-sensitive tests.

Run the completed grammar batch with an explicit seed:

```sh
RBOX_GNU_FUZZ_SEED=20260822 RBOX_GNU_FUZZ_ITERATIONS=100 \
  /src/tests/gnu/fuzz-coreutils-options.sh completed
```

On failure the fuzzer prints both a seed/iteration replay and the exact
shell-escaped argv.  Add every discovered counterexample to the deterministic
suite before fixing it.

`--audit` compares the grammar registry with all 109 manifest rows.  A missing
grammar is a failure, just as a missing command or GNU oracle is a failure in
the runner's `--audit`.  Do not add allowlists, expected-failure entries, or
skip paths for unimplemented commands/options.  Implement a command's complete
documented option grammar and complex operand behavior before adding it to the
completed registry.
