# GNU toolchain qualification

## Binutils 2.42

Run on each native Linux architecture. Use a staged Rustbox installation, a clean GNU binutils 2.42 source tree and a new output directory. The first command also runs against the compact install. It needs Python 3 with assertions enabled, a C compiler and independent GNU sed and ar in the system path.

```sh
python3 tests/toolchain/installed.py "$stage/usr/bin"
bash tests/toolchain/binutils.sh "$stage/usr/bin" "$source/binutils-2.42" "$work/binutils-build"
```

The installed tests run 70 commands per profile. They compare deterministic `ar cru` output, reject incompatible modifiers without changing the archive, and check deferred `sed -e` reads against GNU sed. Cases include binary data, missing files, repeated reads and early termination. Separate checks cover unsupported scripts and output aliasing.

The build puts the full install first in PATH. A second directory provides only Bash (also as sh), Make, gcc, cc, g++, as and ld. Native compilers can use their own internal tools and absolute paths remain available. This exercises restricted command lookup on a host with development headers and libraries. Full rootfs isolation remains open.

The default run omits manuals and Info pages. Configure probes for makeinfo and ar plugin support may fail. The build uses ordinary objects without LTO. Set `WITH_INFO=1` to supply host makeinfo for a separate run. See [binutils.sh](binutils.sh) for optional components disabled in this profile.

Inspect `configure.log` and `build.log` in the output directory. The driver checks five generated translation Makefiles and the versions of eight tools. It assembles a native object, archives it, links the archive, inspects the ELF header and symbol, and verifies that the linker evaluates `--defsym test=start+16`. The linker build also exercises Flex custom input and buffer switching, and Bison yacc output and lookahead handling. These checks do not cover the full upstream testsuite.

## glibc 2.39

Use a full staged install on Linux. Run from the repository root with a clean source tree and a new output directory. Use paths without spaces. The helper checks need Python 3 with assertions enabled, a native C toolchain and GNU binutils and Bison in the host environment.

```sh
python3 tests/toolchain/glibc-tools.py "$stage/usr/bin"
bash tests/toolchain/plural.sh "$stage/usr/bin/bison" "$src/glibc-2.39"
JOBS=4 bash tests/toolchain/glibc.sh "$stage/usr/bin" "$src/glibc-2.39" "$work/glibc" "$src/gawk-5.3.0/gawk"
```

The runs used these source archives. The checksums record the inputs tested.

| Archive | SHA-256 |
| --- | --- |
| [glibc-2.39.tar.xz](https://ftp.gnu.org/gnu/libc/glibc-2.39.tar.xz) | `f77bd47cf8170c57365ae7bf86696c118adb3b120d3259c64c502d3dc1e2d926` |
| [gawk-5.3.0.tar.xz](https://ftp.gnu.org/gnu/gawk/gawk-5.3.0.tar.xz) | `ca9c16d3d11d0ff8c69d79dc0b47267e1329a69b39b799895604ed447d3ca90b` |

Build GNU Awk separately with the host tools. Its path can also be supplied as the fourth argument, which defaults to `/usr/bin/gawk`.

```sh
(cd "$src/gawk-5.3.0" && ./configure --disable-nls --disable-extensions --without-readline && make -j8)
```

### Bootstrap dependencies

The driver puts Rustbox first in PATH and adds only Bash (also as sh), Make, Python 3, gcc, cc, g++, as and ld. Host headers, compiler internals, libraries and absolute paths remain accessible. GNU Awk runs by absolute path. The version and dependency scripts need features such as output pipes and `asorti` beyond the current Rustbox AWK profile. Configure checks the GNU Bison version banner using `/usr/bin/bison`. Make overrides this with the staged Rustbox generator. The product check verifies its output in `intl/plural.c`.

The build uses `--prefix=/usr --disable-werror --without-selinux` and silent Make rules. `-U_FORTIFY_SOURCE` lets glibc control fortification on compilers that inject a distribution default. Optional documentation and translation tools may be absent. The driver stages `make install` under the build directory in `sysroot` and uses `LINGUAS=` to omit message catalogs. The upstream testsuite and a fully isolated rootfs remain open.

Rustbox now partitions independent objdump reports into ordered child processes, each using at most half the soft descriptor limit for operands, capped at 512. The original 1,024-descriptor limit can stay in effect for installation. The helper test compares 2,048 reports in order using a limit of 32. Recreate the build directory after a failed attempt. Make can retain empty intermediate files even when installation reports success.

### What the checks establish

The helper tests compare archive bytes and ELF section selection with GNU tools, exercise extraction errors and remove 2,048 files under a 32-descriptor limit. The grammar test compares 16 actual plural expressions with GNU Bison for tree structure, parse status and consumed bytes. It also requires a conflict-count mismatch to fail before generating output.

The driver saves configure, build and product logs. [The product checks](glibc-products.sh) scan for unexpected diagnostics, check the architecture-specific configure probe and compare the actual glibc stub section list against GNU objdump. They replay the filter with Rustbox, inspect the result using GNU readelf and relink the object. Static and dynamic C programs use the new startup objects and libc. Both verify the version, thread creation and joining, and thread-local storage isolation. The dynamic check records the exact libc selected by the new loader in `loaded`.

[The installation checks](glibc-installed.sh) reject unexpected installation errors, verify the architecture in both linker scripts and compare the installed stub declarations with GNU objdump's section list from the static archive. A second pair of probes compiles with `--sysroot` and links with the installed startup objects and libraries. The loader trace goes to `installed.loaded`. These paths cover the tested Linux lib64 layouts.

### Recorded runs

ARM64 used the staged tools for a clean build. After expanding objdump to support installation, we regenerated the format and stub files, staged a fresh install, and repeated the product and installation checks. The first x86_64 build used GNU readelf, objdump and objcopy in addition to the bootstrap tools above. A second configure with Rustbox produced an identical `config.h`. A separate copy of the object tree used the new configuration to regenerate the removal list and cleaned object and relink libc through glibc's own Make rules. The resulting shared library matched the original byte for byte. Installation used Rustbox ELF tools. A single clean x86_64 run of the complete driver still needs verification.

## Lookup, locking and library resolution

Run `python3 tests/toolchain/helpers.py "$stage/usr/bin" helpers.trace` with Python assertions enabled, host Debian or Ubuntu which, util-linux flock, glibc ldd, Make and a C compiler. Compare one or more traces with `lean --run proofs/BuildHelpers.lean helpers.trace`. Run TLC with `proofs/FlockWait.tla` and `proofs/FlockWait.cfg`. The model assumes fair scheduling of a clock and two exclusive commands. Shared lock compatibility is checked against Linux and the Lean specification.

## Recursive diff and unified patch sets

Run `python3 tests/toolchain/trees.py "$stage/usr/bin" tree.trace` with GNU diff and patch installed. Then run `lean --run proofs/PatchBatch.lean tree.trace` and TLC on `proofs/PatchBatch.tla` with its matching configuration. The four producer and consumer combinations cover spaces, header-like content, missing final newlines, dry runs, creations, deletions, reversal and executable mode preservation. GNU epoch labels are tested in UTC. Rejection tests check file identities as well as contents. A four-writer race exercises serialization, and interruption is tested before publication.
