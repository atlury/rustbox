# Rustbox engines

## Verify the local source tree

Cargo uses local path dependencies for the Rustbox release. Engine imports live here, Linux libc lives in platform/libc and the shared crates and ABI adapters live in crates. The formatter also includes two tracked uutils modules directly. The counts below include Rustbox's own packages. Bash, Make, the Rust toolchain and the separately staged zpk provider are outside this Cargo graph.

To check a committed revision, start with Rust 1.99.0 and both Linux musl targets available. Run this from the repository root. The export contains only tracked build inputs and the strict compiler wrapper. It excludes backup, any previous build products and the local Cargo cache.

```sh
set -eu
work=$(mktemp -d)
git archive HEAD .cargo/config.toml Cargo.lock Cargo.toml Makefile applets crates engines platform \
    tests/archive-codecs/strict.py tests/installed-size.py | tar xf - -C "$work"
(
    cd "$work"
    export RUSTUP_TOOLCHAIN=1.99.0 CARGO_HOME="$work/empty" CARGO_TARGET_DIR="$work/target"
    export RUSTC_WRAPPER="$work/tests/archive-codecs/strict.py"
    export RUSTBOX_LLVM_LIB="$(rustc --print sysroot)/lib"
    mkdir "$CARGO_HOME"
    for arch in aarch64 x86_64; do
        for profile in full compact; do
            with_objdump=1
            if [ "$profile" = compact ]; then with_objdump=0; fi
            make release install TARGET="$arch-unknown-linux-musl" WITH_OBJDUMP="$with_objdump" \
                DESTDIR="$work/$arch/$profile"
            test ! -e "$CARGO_HOME/registry"
            test ! -e "$CARGO_HOME/git"
        done
    done
    python3 tests/installed-size.py "$work"
)
```

The size check requires GNU readelf or `READELF=llvm-readelf`. It checks the command inventory difference, symbol stripping and the objdump limits on both targets. The x86 [table packer](binbun-x86/compact.py) reads the original XED tables from Git revision `4155c1a9`. Run `bash tests/compact-decoders.sh` from the repository root with that revision available to compare both decoder outputs. Release builds use the packed sources directly.

The full graph contains 45 packages, including 21 engine packages. Compact contains 42, including 19 engine packages. Omitting objdump drops its applet and the [binbun-x86](binbun-x86/) and [fARM64](farm64/) decoders. The two architectures select the same packages in each profile.

| Consumer | Engine and provenance | Rustbox changes |
| --- | --- | --- |
| Flex | [Shared sedes scanner](sedes/src/scanner.rs) | Builds a byte scanner from multiple rules and minimizes the DFA using Hopcroft partition refinement. |
| Bison | [lilytub-lalr 0.1.17](https://crates.io/crates/lilytub-lalr/0.1.17) | Uses `core` and `alloc` with ordered maps for symbols and state lookup. Accepts numbered productions and computes LALR tables. |

Both are library targets. Their upstream license and attribution files accompany the source. The allocation exception in the [project goal](../GOAL.md#allocation-exception) applies to both. Their Linux frontends and startup code are outside the engines. Both generators passed the [Linux 6.12 Kbuild workload](../GOAL.md#flex-and-bison-qualification).

## sed

Rustbox adopts the MIT-licensed [sedes-sed 0.3.0](https://crates.io/crates/sedes-sed/0.3.0) as its sed upstream. The archive SHA-256 is `19fd223fbc67631a6cacd860b16a4b30de30cf2c4a8d96bf44a87b24388f0f69`. Its [source revision](https://github.com/jasisz/sedes/tree/d7e008b6327775442937baeeab50cdded3e8b6c8) matches the imported parser and NFA sources before the Rustbox port.

The [rustbox-sedes library](sedes/src/lib.rs) compiles C-locale basic and extended byte expressions to prioritized Thompson NFAs with DFA fast paths and a memoized backreference path. The port uses only `core` and `alloc`, has zero Cargo dependencies, forbids unsafe code, and retains the [upstream license](sedes/LICENSE). Its standalone applet uses confined streaming I/O from the audited Linux ABI. Script-requested file writes and reads, shell execution, and in-place editing fail closed as required by the approved ABI scope.

The sed-only baseline was 268,032 bytes on x86_64 and 241,376 bytes on AArch64. The Rust executable driver passes the twelve published `sed-bugs` behavior profiles, raw-byte and streaming cases, confinement checks, a GNU differential corpus, and byte-exact Linux 6.12 `scripts/mksysmap` output of 7,773,171 and 7,463,429 bytes respectively. Engine tests include independent capture spans for repeated nullable groups and backreferences. Updated Linux runs passed ASan and Valgrind. The bounded AFL++ differential run completed two visible queue cycles and saved no crash inputs before its enforced timeout.

[SedCapture.lean](../proofs/SedCapture.lean) proves the register effects of group open, descendant reset, close, and capture-mode memo-key identity. [SedCapture.tla](../proofs/SedCapture.tla) specifies bounded open, close, and unwind transitions and their register invariants. Lean 4.36 checks the proof without placeholders. TLC 2.19 checked all 238,284 distinct states of the six-step capture model, including its terminal state. These artifacts do not establish line-by-line equivalence for the whole sed implementation.

Upstream exercised the Sedno Lean kernel as a workload and reports differential fuzzing against GNU sed. Its [verification plan](https://github.com/jasisz/sedes/blob/d7e008b6327775442937baeeab50cdded3e8b6c8/DESIGN.md) describes empirical checks. The [sed-bugs repository](https://github.com/jasisz/sed-bugs) records findings and per-issue patch status in the reference implementations.

The shared sed/grep executable is 282,720 bytes on x86_64 and 254,752 bytes on AArch64. The grep profile passed 114 GNU differential comparisons per target, plus byte-exact header generation from Linux 6.12 `syscallhdr.sh` and `syscalltbl.sh` on the x86 syscall table. The existing sed suite also passed against the shared executable on both hosts. Run the [grep test](../tests/grep.rs) with the installed grep path, the GNU grep path and an optional Linux source directory.

The [engine catalog](CATALOG.md) records open alternatives, exact compiler configurations and workload results.
