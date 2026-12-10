# Rustbox engines

| Consumer | Engine and provenance | Rustbox changes |
| --- | --- | --- |
| Flex | [redfa 0.0.3](https://crates.io/crates/redfa/0.0.3) | Uses `core` and `alloc`. The minimizer tracks visited states with a `BTreeSet`, removing the `bit-set` dependency. |
| Bison | [lilytub-lalr 0.1.17](https://crates.io/crates/lilytub-lalr/0.1.17) | Uses `core` and `alloc` with ordered maps for symbols and state lookup. Accepts numbered productions and computes LALR tables. |

Both are library targets. Their upstream license and attribution files accompany the source. The allocation exception in the [project goal](../GOAL.md#allocation-exception) applies to both. Their Linux frontends and startup code are outside the engines. Both generators passed the [Linux 6.12 Kbuild workload](../GOAL.md#flex-and-bison-qualification).

## sed

Rustbox adopts the MIT-licensed [sedes-sed 0.3.0](https://crates.io/crates/sedes-sed/0.3.0) as its sed upstream. The archive SHA-256 is `19fd223fbc67631a6cacd860b16a4b30de30cf2c4a8d96bf44a87b24388f0f69`. Its [source revision](https://github.com/jasisz/sedes/tree/d7e008b6327775442937baeeab50cdded3e8b6c8) matches the imported parser and NFA sources before the Rustbox port.

The [rustbox-sedes library](sedes/src/lib.rs) compiles C-locale basic and extended byte expressions to prioritized Thompson NFAs with DFA fast paths and a memoized backreference path. The port uses only `core` and `alloc`, has zero Cargo dependencies, forbids unsafe code, and retains the [upstream license](sedes/LICENSE). Its standalone applet uses confined streaming I/O from the audited Linux ABI. Script-requested file writes and reads, shell execution, and in-place editing fail closed as required by the approved ABI scope.

The sed-only baseline was 268,032 bytes on x86_64 and 241,376 bytes on AArch64. The Rust executable driver passes the twelve published `sed-bugs` behavior profiles, raw-byte and streaming cases, confinement checks, a GNU differential corpus, and byte-exact Linux 6.12 `scripts/mksysmap` output of 7,773,171 and 7,463,429 bytes respectively. Engine tests include independent capture spans for repeated nullable groups and backreferences. Updated Linux runs passed ASan and Valgrind. The bounded AFL++ differential run completed two visible queue cycles and saved no crash inputs before its enforced timeout.

[SedCapture.lean](../proofs/SedCapture.lean) proves the register effects of group open, descendant reset, close, and capture-mode memo-key identity. [SedCapture.tla](../proofs/SedCapture.tla) specifies bounded open, close, and unwind transitions and their register invariants. Lean 4.36 checks the proof without placeholders. TLC execution remains pending because the available host has no Java runtime and the attempted ephemeral runtime was interrupted. These artifacts do not establish line-by-line equivalence for the whole sed implementation.

Upstream exercised the Sedno Lean kernel as a workload and reports differential fuzzing against GNU sed. Its [verification plan](https://github.com/jasisz/sedes/blob/d7e008b6327775442937baeeab50cdded3e8b6c8/DESIGN.md) describes empirical checks. The [sed-bugs repository](https://github.com/jasisz/sed-bugs) records findings and per-issue patch status in the reference implementations.

The shared sed/grep executable is 280,960 bytes on x86_64 and 252,976 bytes on AArch64. The first grep profile passed 66 GNU differential comparisons per target, plus byte-exact header generation from Linux 6.12 `syscallhdr.sh` and `syscalltbl.sh` on the x86 syscall table. The existing sed suite also passed against the shared executable on both hosts. Run the [grep test](../tests/grep.rs) with the installed grep path, the GNU grep path and an optional Linux source directory.

The [engine catalog](CATALOG.md) records open alternatives, exact compiler configurations and workload results.
