# Converter-driven head review

`HEAD-001` and `HEAD-002` are repaired in the selected Linux scope. Raw arguments
and byte headers prevent replacement-character shadow files from being selected.
Negative counts now emit all but the requested suffix, for bytes or LF/NUL
records. Count suffixes, saturating overflow, signed counts, obsolete first-option
syntax, long-option abbreviations and GNU/POSIX option ordering are implemented
in Lean. Existing native primitives and their archives are unchanged.

The [GNU head manual](https://www.gnu.org/software/coreutils/manual/html_node/head-invocation.html)
guides behavior. The configured GNU Coreutils 9.11 source and executable are
separately pinned in [the evidence](../../evidence/head-audit.json). The earlier
[byte](head-prefix.md) and [line](head-lines.md) contracts remain historical
evidence for their pure models and adapters; their former production route and
one-byte line-reading implementation are superseded here.

## Conversion and reuse

Autoform `2aea8bee73d176b659c1f77e70e8de6799abec76` converted configured `src/head.c`
into 118 definitions with 917 holes, including header helpers and the initializer.
The model compiles with the isolated Autoform toolchain. The scalar
regular-file/stream selection, block-size validation and line-retention conditions
are partially adopted in `Selection.lean`, with GPL-3.0-or-later attribution.

The generated stream-elision and backward-scan bodies retain pointer/memory and
error-path holes. Hole-free wrappers still depend on incomplete helpers. The
hole-free `write_header` model assigns its static initializer on each function
entry; it is not a correct replacement for cross-file header state. Original
Lean fills these gaps and keeps that state explicitly. Generated compilation is
not claimed as native execution, model equivalence or applet completion.

Existing byte carriers, raw invocation snapshots, owned cat input acquisition,
read/write/seek/stat primitives and the tail two-list queue are reused. Prior
head prefix specifications supply independent finite comparison expectations.
No new handwritten C, Rust source, native boundary or dependency is introduced.
Existing C/runtime integration remains migration and trust debt.

## Execution

Positive byte reads never request beyond the remaining count. Line reads use
bounded 8192-byte chunks and restore regular-file positions after the chosen
delimiter. Pipes may consume the remainder of that read, matching the tested
GNU behavior. A failed backward seek on a regular input warns while retaining
the valid prefix and GNU exit behavior; it does not silently pretend to restore
the descriptor.

Negative regular-file counts use metadata and backward windows where GNU's
file/stream selection permits it. Small files, proc-like files and pipes use
incremental suffix retention. Byte retention is proportional to the requested
suffix actually received; line retention stores the trailing records and bounded
extra chunks. Large counts do not eagerly allocate large buffers. Saturation to
`UINTMAX_MAX` preserves GNU's immediate no-read infinite-elision case.

Unterminated final records count toward excluded lines. LF/NUL selection,
short inputs, zero counts, raw names and byte headers survive all tested chunk
partitions. Input-close errors cannot hide a preceding output or header failure
and cause consumption of a later file. Output validity is checked when writing,
so empty output with caller-closed stdout retains GNU behavior.

## Evidence and remaining work

- 670 public GNU byte-output/status comparisons match, with 374 repairs against
  the immediately preceding binary. Large cases omit the slow prior implementation.
- 105 runtime profiles include 104 matches, covering shared offsets, small/large
  regular files, live input without EOF, live elision, closed stdout, owned
  self-append and an actual injected backward-seek failure. One SIGPIPE-status
  difference remains: rboxv returns 1 where the reference terminates by SIGPIPE.
- 30 private-root comparisons match for raw paths without procfs, dispatch routes,
  raw headers, unreadable files and denied parent search permissions.
- 142,256 compiled partition/specification cases and 16 count controls pass.
  Additional controls cover no-read cases, bounds, exact-copy shrink errors,
  selection and output/close failure priority. These are finite checks, not an
  all-input equivalence proof.
- Six existing prefix-model facts compile with their printed axioms; two false
  claims are rejected. Thirteen old adapter scenarios pass, but those adapters
  are no longer the production implementation and do not prove the new effects.
- Three focused Valgrind profiles compare elision and raw headers with the
  disclosed Lean runtime baseline. This is not a clean-runtime claim.

`HEAD-M1` retains exact diagnostics/localization, signal conventions, additional
fault-output/timing behavior, concurrent input changes, platform/resource limits
and full native/runtime refinement. The pipe algorithms need not emit identical
intermediate amounts before an I/O error; their complete successful output and
selected live/error behavior are checked separately. Existing deep-path helpers
may also extend GNU pathname limits; full dialect compatibility is not claimed.

`HEAD-M2` records the historical absolute 64 MiB process-RSS cap. It remains unmet:
the selected 32 MiB file runs use about 114 MiB RSS, and even the same binary's
`true` invocation has a comparable footprint. Both older integration suites
retain their assertions and fail at that cap; they are not reported as passing
full suites. Exact measurements and failure logs are preserved in the receipt.

The converter workflow remains **in progress**. Registration, a repaired finding
or a passing selected scope does not increment the completed-applet count.
