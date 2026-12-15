# Archived command qualification

The archive supplies several different kinds of evidence. Its Rust tests target
POSIX.1-2017 and selected extensions. The XCU inventory targets POSIX.1-2024.
Generated rows can repeat the same invocation thousands of times. A matching
invocation carries no automatic credit for the associated prose or an entire
standard.

## Results against c9df17a4

Both full and compact on ARM64 and x86_64 gave the same results in disposable
Linux 6.12 QEMU guests with no disk or network. Counts are per installation.

| Workload | Before | After |
| --- | ---: | ---: |
| Registered Rust tests | 680/693 | 690/693 |
| Alternate sed suite | 16/41 | 16/41 |
| Distinct GNU comparisons | 115/119 | 116/119 |
| Standalone scripts | 1/8 | 3/8 |
| Boundary checks | 20/20 | 38/38 |
| [Existing reference suite](../toolchain/reference-profile.sh) | 561/561 | 561/561 |
| Additional direct checks | unmeasured | 1,586/1,586 |
| Archived properties, 32 cases each | unmeasured | 18/18 |

Both builds ran with a real terminal child for ps -a. Eight unavailable
getconf cases in the old build receive no credit, including a negative test
that accepts a missing command. No credited pass regressed.

On each architecture [GNU controls](controls.sh) ran 82 of the same Rust
assertions with GNU sed 4.9 and gawk 5.2.1. They failed the same 25 alternate
sed tests, the registered hold-space newline test and the AWK replacement
escape test. Rustbox also timed out on an AWK loop reading a path without
`--input`. All 28 remain recorded as failures. The other reference mismatches
cover two unsupported AWK shell operations and bc's nonzero arity error status.

The mktemp, cut streaming and dd stream scripts passed. First failures in
the other five involve the archived compression limit, diff directory
diagnostics, findmnt queries and two lscpu alternate-root queries. Later
assertions in stopped scripts receive no credit. Of 680 test files, 66 went
into the Rust driver, one into the property driver and eight standalone
scripts ran. The remaining 605 files have inventory records only in this run.

## Changes and size

getconf uses the existing Linux libc for common build variables. The complete
XCU variable set and `-v` remain open. The new link shares rustbox-primitives.
cut streams byte and character ranges, uses wc's incomplete UTF-8 check and
supports blank-separated fields with the archive's `-F` separator convention.
dd recognizes /dev/full and checks the directory flag on inherited descriptors.
xargs rejects an empty replacement string with the archive's usage status 2.
sed respects POSIXLY_CORRECT for N at EOF. unzip -l reuses the existing verbose
listing format. Command groups share usage and version output.

| Installed executable bytes | Full | Compact | Increase per profile |
| --- | ---: | ---: | ---: |
| ARM64 | 5,556,952 | 5,087,008 | 8,672 |
| x86_64 | 6,546,224 | 6,049,088 | 11,352 |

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
