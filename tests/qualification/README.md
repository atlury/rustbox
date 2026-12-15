# Archived command qualification

The archive supplies several different kinds of evidence. Its Rust tests target
POSIX.1-2017 and selected extensions. The XCU inventory targets POSIX.1-2024.
Generated rows can repeat the same invocation thousands of times. A matching
invocation carries no automatic credit for the associated prose or an entire
standard.

## Results against 763c8ba7

Both full and compact on ARM64 and x86_64 gave the same results in disposable
Linux 6.12 QEMU guests with no disk or network. Counts below are per installation.

| Workload | Before | After | Still open |
| --- | ---: | ---: | --- |
| Registered Rust tests | 669/693 | 679/693 | 6 failures and 8 unavailable |
| Alternate sed suite | 16/41 | 16/41 | 25 failures |
| Distinct reference comparisons | 106/119 | 115/119 | 4 differences |
| Standalone scripts | 1/8 | 1/8 | 7 failed scripts |
| New boundary checks | stopped at first failure | 20/20 | limited fixtures |
| [Existing reference suite](../toolchain/reference-profile.sh) | earlier run | 561/561 | separate suite |

The raw Rust result is 696 passes and 38 failures. One negative test accepts
the failure to launch the missing getconf command. The ledger counts all eight
getconf tests as unavailable, leaving 695 credited passes. No passing case
regressed between the two builds. The two sed suites have different expectations
for unterminated lines and remain separate. No archived test was edited.

The registered failures involve xargs with an empty replacement string,
ps -a in a guest without eligible terminal tasks, an AWK getline loop that
timed out without an approved input file, the expected literal ampersand in
AWK gsub, cut -F and the final newline in sed hold-space reversal.
The reference mismatches involve two AWK shell operations outside the allowed
command set, bc math library arity error status and sed N followed by D in
POSIX mode. Keep these visible even where the expected behavior is disputed.

The concurrent mktemp script passed. First failures in the other scripts
involved the archived compression limit, cut output before EOF, diff directory
diagnostics, dd writing to /dev/full, findmnt table queries and two lscpu
alternate-root queries. Later assertions in a stopped script have no credit.
Across 680 test files, rustc included 66 archived files in the driver and
eight standalone scripts ran. The other 606 files remain inventory only here.

## What changed

AWK calls the existing static musl math functions and a caller-owned rand_r
state through rustbox-sys. It supports zero-argument fflush for stdout and
reports invalid regular expressions. cmp shares the size parser for byte limits
and offsets. uniq can publish a named output through the atomic sort writer.
ps supports terminal selection, compact full and long layouts and three scheduler
fields. Head, tail and wc have usage headings.

| Installed executable bytes | Full | Compact | Increase per profile |
| --- | ---: | ---: | ---: |
| ARM64 | 5,548,280 | 5,078,336 | 18,248 |
| x86_64 | 6,534,872 | 6,037,736 | 23,200 |

Each executable is counted once. AWK accounts for 14,416 and 18,848 bytes
of growth respectively. Test dependencies stay in this separate Cargo workspace.

## Reproduce

Use the repository toolchain, Lean 4.36 and Python 3.9 or newer. Run from the
repository root. Supply an installed full stage and repeat the driver build
with the x86_64 Linux musl target. Use the matching target linker.

```sh
python3 tests/qualification/index.py "$FULL/usr/bin" "$OUT"
cargo test --frozen --manifest-path tests/qualification/Cargo.toml \
  --target aarch64-unknown-linux-musl --test posix --no-run
```

To include module attribution in files.csv, append the two emitted
`debug/deps/posix-*.d` files to the index command after building both drivers.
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
The other 41,451 rows receive no execution credit. XCU name overlap is 92/171
and GNU bootstrap name overlap is 105/108. Neither establishes compatibility.

In a disposable Linux guest, copy the emitted test executable as /qa/posix,
the generated jobs.json, this directory's shell and Python files and the eight
backup/tests Python scripts listed in run.sh into /qa. Provide both stages,
procfs, sysfs, devtmpfs, a writable /tmp, /shell/sh linked to Bash, Python,
GNU coreutils, gawk, bc, m4, diffutils, grep and sed. Use absolute paths.
Run as root for the directory test that switches to an unprivileged uid.
Capture the console of each build and architecture, including the two markers
below. Apply an outer guest deadline. A nonzero suite result means gaps remain.

```sh
rc=0
sh /qa/run.sh /qa /full/usr/bin /compact/usr/bin || rc=$?
echo "SUITE_RC $rc"
echo QA_COMPLETE
exit "$rc"
```

The adapter resolves commands against the selected stage after env -i and
keeps streams attached directly for cut and dd. The oracle compares status
and stdout, except for explicitly diagnostic probes which require both sides
to fail with stderr. Each reference must be distinct from the candidate.
The existing reference suite runs separately after SUITE_RC on the candidate.

```sh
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
