# GNU toolchain qualification

## Binutils 2.42

Run on each native Linux architecture. Use a staged Rustbox installation, a clean GNU binutils 2.42 source tree and a new output directory. The first command also runs against the compact install. It needs Python 3 with assertions enabled, a C compiler and independent GNU sed and ar in the system path.

```sh
python3 tests/toolchain/installed.py "$stage/usr/bin"
bash tests/toolchain/binutils.sh "$stage/usr/bin" "$source/binutils-2.42" "$work/binutils-build"
```

The installed tests run 70 commands per profile. They compare deterministic `ar cru` output, reject incompatible modifiers without changing the archive, and check deferred `sed -e` reads against GNU sed. Cases include binary data, missing files, repeated reads and early termination. Separate checks cover unsupported scripts and output aliasing.

The build puts the Awk wrapper and full install first in PATH. A separate directory provides only Bash (also as sh), Make, gcc, cc, g++, as and ld. Native compilers can use their own internal tools and absolute paths remain available. This exercises restricted command lookup on a host with development headers and libraries. Full rootfs isolation remains open.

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

For a build using Rustbox Awk and Bison, use the following commands. GNU Awk is needed only for the independent replay and the earlier reference route. The [wrapper](glibc-awk.sh) declares a read root for gen-sorted.awk and one extra input plus 22 outputs for versions.awk. A [temporary configure copy](glibc-configure.py) accepts the actual Rustbox version strings at the two GNU banner checks. Keep the source tree unchanged. These adaptations are specific to 2.39.

```sh
JOBS=2 bash tests/toolchain/glibc.sh "$stage/usr/bin" "$src/glibc-2.39" "$work/rb" --rustbox
python3 tests/toolchain/glibc-replay.py "$src/gawk-5.3.0/gawk" "$src/glibc-2.39" "$work/rb/obj"
```

For the reference route, build GNU Awk separately with the host tools. Its path can also be supplied as the fourth argument, which defaults to `/usr/bin/gawk`.

```sh
(cd "$src/gawk-5.3.0" && ./configure --disable-nls --disable-extensions --without-readline && make -j8)
```

### Bootstrap dependencies

The driver puts Rustbox first in PATH and adds only Bash (also as sh), Make, Python 3, gcc, cc, g++, as and ld. Host headers, compiler internals, libraries and absolute paths remain accessible. The reference route runs GNU Awk by absolute path and checks the GNU Bison version banner using `/usr/bin/bison`. Both routes use the staged Rustbox Bison for Make. The product check verifies its output in `intl/plural.c`.

The build uses `--prefix=/usr --disable-werror --without-selinux` and silent Make rules. `-U_FORTIFY_SOURCE` lets glibc control fortification on compilers that inject a distribution default. Optional documentation and translation tools may be absent. The driver stages `make install` under the build directory in `sysroot` and uses `LINGUAS=` to omit message catalogs. The upstream testsuite and a fully isolated rootfs remain open.

Rustbox now partitions independent objdump reports into ordered child processes, each using at most half the soft descriptor limit for operands, capped at 512. The original 1,024-descriptor limit can stay in effect for installation. The helper test compares 2,048 reports in order using a limit of 32. Recreate the build directory after a failed attempt. Make can retain empty intermediate files even when installation reports success.

### What the checks establish

The helper tests compare archive bytes and ELF section selection with GNU tools, exercise extraction errors and remove 2,048 files under a 32-descriptor limit. The grammar test compares 16 actual plural expressions with GNU Bison for tree structure, parse status and consumed bytes. It also requires a conflict-count mismatch to fail before generating output.

The driver saves configure, build and product logs. [The product checks](glibc-products.sh) scan for unexpected diagnostics, check the architecture-specific configure probe and compare the actual glibc stub section list against GNU objdump. They replay the filter with Rustbox, inspect the result using GNU readelf and relink the object. Static and dynamic C programs use the new startup objects and libc. Both verify the version, thread creation and joining, and thread-local storage isolation. The dynamic check records the exact libc selected by the new loader in `loaded`.

[The installation checks](glibc-installed.sh) reject unexpected installation errors, verify the architecture in both linker scripts and compare the installed stub declarations with GNU objdump's section list from the static archive. A second pair of probes compiles with `--sysroot` and links with the installed startup objects and libraries. The loader trace goes to `installed.loaded`. These paths cover the tested Linux lib64 layouts.

### Recorded runs

The reference driver passed in clean build directories on ARM64 and x86_64, with JOBS=3 and JOBS=18 respectively. Clean `--rustbox` builds and installs then passed with JOBS=1 and JOBS=6 respectively. The staged Awk SHA-256 digests were `597299d1019af939f48b1b608c547d6e613d240dc53d17fafddd705abd3bbe1c` on ARM64 and `a12a152d7417ce0e9c00644032d91894f2e4ca0965e88831843f5be8bcb92341` on x86_64. Keep the build manifests with the corresponding sysroots. Generator replays on newer binaries qualify only the named inputs and outputs.

Both architectures passed the same product checks. Both used the staged Rustbox ELF tools throughout, including installation at a soft limit of 1,024 descriptors. Both compiled the parser with Rustbox Bison. The build and installation probes selected the corresponding new libc and passed static and dynamic checks. The sysroot archives were read back and verified against the installed file hashes and symlink targets, covering 1,397 regular files on ARM64 and 1,404 on x86_64. This tests the restricted PATH with the listed bootstrap dependencies. The upstream glibc test suite and a fully isolated build remain open.

## Lookup, locking and library resolution

Run `python3 tests/toolchain/helpers.py "$stage/usr/bin" helpers.trace` with Python assertions enabled, host Debian or Ubuntu which, util-linux flock, glibc ldd, Make and a C compiler. Compare one or more traces with `lean --run proofs/BuildHelpers.lean helpers.trace`. Run TLC with `proofs/FlockWait.tla` and `proofs/FlockWait.cfg`. The model assumes fair scheduling of a clock and two exclusive commands. Shared lock compatibility is checked against Linux and the Lean specification.

## Recursive diff and unified patch sets

Run `python3 tests/toolchain/trees.py "$stage/usr/bin" tree.trace` with GNU diff and patch installed. Then run `lean --run proofs/PatchBatch.lean tree.trace` and TLC on `proofs/PatchBatch.tla` with its matching configuration. The four producer and consumer combinations cover spaces, header-like content, missing final newlines, dry runs, creations, deletions, reversal and executable mode preservation. GNU epoch labels are tested in UTC. Rejection tests check file identities as well as contents. A four-writer race exercises serialization, and interruption is tested before publication.

Generate the historical fixture from the local Git objects, then copy the resulting directory to each Linux runner. The two revisions bracket 58 additions to tests/toolchain, tests/module-tools and tests/rootfs. The update variant uses commits 1bba2037 and 06245e84 and includes snapshots of 16 existing files alongside 13 additions. Both variants check dry-run paths, inode numbers, timestamps and contents before applying and reversing the patch. The mode tests use Git-style regular file headers and check both 022 and 077 umasks. Existing directories are locked in device and inode order. Missing ancestors are created parent first, with a nonblocking lock on each new directory. Reversal leaves empty directories. No group rollback is promised after publication starts.

```sh
python3 tests/toolchain/patch_history.py --prepare history
python3 tests/toolchain/patch_history.py "$stage/usr/bin/patch" history history.trace
python3 tests/toolchain/patch_modes.py "$stage/usr/bin/patch"
cmp history/files history.trace
python3 tests/toolchain/patch_history.py --update update
python3 tests/toolchain/patch_history.py "$stage/usr/bin/patch" update update.trace
cmp update/files update.trace
(cd proofs && java -cp "$TLA_JAR" tlc2.TLC PatchParents)
```

## Linux 6.12 userspace headers

Run [headers.sh](headers.sh) in a native build environment. It uses two new output directories. The candidate uses Rustbox and a bootstrap directory with Bash, sh, Make, gcc, cc, as, ld, Perl and Python. The reference uses the normal system path. GNU find, sort, xargs, sha256sum and tar handle independent measurement and packaging after the builds.

```sh
bash tests/toolchain/headers.sh "$stage/usr/bin" "$source/linux-6.12" "$work/headers"
mkdir "$work/uapi"
tar xzf "$work/headers/linux-6.12.0-uapi-$(uname -m).tar.gz" -C "$work/uapi"
(cd "$work/uapi" && sha256sum -c "$work/headers/uapi.sha256")
```

The compared paths and bytes matched for 971 ARM64 and 1,000 x86_64 headers. A second clean run reproduced both compressed archives byte for byte. Keep the manifests with their respective architecture. These runs exercise the Linux `headers` target and package its exported .h files. The separate `headers_install` rsync step is outside this check.

## Large regular archives

Run [large-ar.sh](large-ar.sh) from a fresh directory on the target Linux system. Provide an absolute path to the installed Rustbox bin directory. The test uses gcc from PATH. Set GNU_AR to the absolute path of GNU ar when available.

```sh
GNU_AR=/usr/bin/ar bash "$checkout/tests/toolchain/large-ar.sh" "$stage/usr/bin"
```

The script pads a real relocatable object to 256 MiB plus one byte. It creates and lists a library under a 400 MiB virtual memory limit, links and runs a caller, rebuilds the index, links again and compares both extracted members. The optional GNU check compares entire libraries before and after rejection of an input larger than 1 GiB. The test also covers smaller indexed thin and regular archives.

## GCC 14.2.0 and binutils with the resulting C compiler

Use fresh upstream source trees and new output directories on Linux. Supply a full Rustbox install, native build tools and the GMP, MPFR and MPC development headers and libraries. The dependency prefix in these examples has include and lib directories with Debian-style multiarch layouts.

```sh
JOBS=8 bash tests/toolchain/gcc.sh "$stage/usr/bin" "$source/gcc-14.2.0" "$work/compiler" "$prefix" --rustbox
JOBS=8 bash tests/toolchain/gcc-installed.sh "$stage/usr/bin" "$work/compiler" "$work/staged"
JOBS=8 bash tests/toolchain/binutils.sh "$stage/usr/bin" "$source/binutils-2.42" "$work/tools" "$work/compiler"
```

The first driver builds all-gcc and all-target-libgcc for C only, without the three-stage bootstrap, LTO, multilib or translations. It uses a restricted PATH with explicit Bash, Make, gcc, cc, g++, as and ld. Both awk and gawk invoke the staged Rustbox Awk via [a wrapper](gcc-awk.sh). For a reference run replace `--rustbox` with an absolute path to GNU Awk 5.3.0. The compiler and configure scripts retain access to distribution paths, headers and libraries. Configure probes for ar plugin support and some objdump modes still fail. The build uses ordinary objects. Full isolation, upstream testsuites, other languages and complete self-hosting remain open.

[The product check](gcc-products.sh) gets the target triple from the newly built driver, validates the generated language hooks and checks which libgcc.a the new driver selects. It links a C program using static libgcc and checks its linker map for archive member use. The program exercises 128-bit division and prints the compiler version. To repeat the checks on an existing tree use `bash tests/toolchain/gcc-products.sh "$work/compiler"` with the same staged tools on PATH. The binutils driver accepts the GCC work directory as its fourth argument. It verifies that gcc selects cc1 there, then runs the ordinary binutils product checks. Host g++ remains available.

The [installation check](gcc-installed.sh) stages install-gcc and install-target-libgcc into a new DESTDIR. It verifies that the installed driver selects the staged cc1 and static runtime, then repeats the division and linker map checks without a build-tree -B option. A first x86_64 install returned success despite missing Perl and pod2man and left a timestamp in gcc.1. The driver now stages the release manual in the object directory, rejects ignored Make errors and compares the installed page with the release file.

The x86_64 Ubuntu run used a GCC 13 bootstrap compiler. The initial product check looked under the bootstrap target triple. The new compiler reported x86_64-pc-linux-gnu instead. The corrected product check ran separately on the completed build, then the installation check passed with a fresh DESTDIR. A fresh binutils build selected the new cc1 from the GCC build directory. All eight tool version checks, the native assembly, archive, link and symbol probes, and the 16-byte symbol-offset check passed. The Ubuntu build supplied CPPFLAGS and LDFLAGS. The driver also sets CPATH and LIBRARY_PATH for the separate dependency prefix used on ARM64.

An earlier attempt produced an incomplete gcc/Makefile. GCC's generated config.status uses getline for two computed paths. The wrapper declares only Make-hooks and option-includes.mk when both exist. The driver requires both files to be nonempty, checks every distinct line in the generated Makefile and rejects Awk errors and missing commands in the build log. The driver checks diagnostics anywhere on a line because parallel Make jobs can combine their messages. It requires libbacktrace to detect ELF64. The ARM64 guest passed the compiler, install and binutils checks with these gates.

The first x86_64 run lost the option generator with status 137. Its container reported zero OOM kills and the ordinary applet CPU limit is 120 seconds. The script uses insertion sort. The driver now checks the original GCC 14.2.0 generator digest and makes a temporary copy using Rustbox Awk's in-process sort on its output records. The source tree stays unchanged. Libtool also attempts to run a shell from Awk when /etc/ld.so.conf contains include lines. The Bash wrapper implements only that precise libtool query with the Debian /etc/ld.so.conf.d/*.conf include and staged cat. Other include patterns fail. No general system() support is implied.

Replay the actual option files in command order, including all .opt.urls files, with the [comparison driver](gcc-replay.sh). Supply the file arguments from the gawk command in build.log. Both architectures matched GNU Awk 5.3.0 byte for byte on the x86_64 set of 32 inputs. The 4,521 records totalled 461,127 bytes with SHA-256 `a3d8a62c5645969f27677e62194b0d0295ec4d6f4a0453230f84c2f1f063b367`. Both interpreters identified the staged Awk as ELF64 using libbacktrace's script.

```sh
bash tests/toolchain/gcc-replay.sh "$stage/usr/bin/awk" "$gawk" "$work/compiler/bootstrap/opt-gather.awk" \
    "$source/gcc-14.2.0/libbacktrace/filetype.awk" "$source/gcc-14.2.0/gcc/opt-gather.awk" "${inputs[@]}"
```

### Combined consumer

Supply a matching glibc sysroot and the two probe sources generated by the preceding build drivers. Use absolute paths or run from the repository root.

```sh
bash tests/toolchain/combined.sh "$stage/usr/bin" "$work/staged" "$work/tools" \
    "$work/rb/sysroot" "$work/compiler/probe.c" "$work/rb/probe.c" "$work/combined"
```

The [combined check](combined.sh) compiles the probes with the installed gcc, explicit GCC and glibc headers, and the new assembler. The new ar packs them together. The check pins the linker, checks both libgcc maps, reads the program interpreter with the new readelf and verifies the loader selects the installed libc. The static and dynamic executables must each pass the 128-bit division, pthread and thread-local tests and print the expected compiler and library versions. Explicit startup objects and library paths avoid accidental host libraries. The compiler itself still uses the bootstrap host environment.

Both the ARM64 guest and the x86_64 Linux container passed with freshly built GCC and binutils, including the runs using Rustbox Awk. The fresh x86_64 C and target runtime build took 33 minutes 43 seconds and binutils took 23 minutes 41 seconds under emulation with 12 jobs. These are elapsed times for these particular build environments. These results do not qualify a multistage compiler bootstrap.

### Installed and relocated tools

Use the same GCC installation and binutils build as above. The [installation driver](binutils-installed.sh) stages install-binutils, install-gas and install-ld in a second private DESTDIR. An earlier ARM64 attempt let Automake try to regenerate manual pages. Missing Perl and pod2man caused errors that Make ignored. The driver rejects ignored errors and missing commands. It clears both man_MANS and MANS and omits Info pages. Eight programs must report version 2.42, and assembling, archiving and linking the symbol-offset fixture again must reproduce the original binary.

```sh
bash tests/toolchain/binutils-installed.sh "$stage/usr/bin" "$work/tools" "$work/bin-install"
bash tests/toolchain/combined.sh "$stage/usr/bin" "$work/staged" "$work/bin-install" \
    "$work/rb/sysroot" "$work/compiler/probe.c" "$work/rb/probe.c" "$work/installed" --installed
bash tests/toolchain/bundle.sh "$work/staged" "$work/bin-install" "$work/compiler/probe.c" \
    "$work/rb/probe.c" "$work/bundle"
mkdir "$work/relocated"
tar xzf "$work/bundle/tools.tar.gz" -C "$work/relocated"
(cd "$work/relocated" && sha256sum -c --quiet SHA256SUMS && \
    bash combined.sh "$stage/usr/bin" gcc binutils "$work/rb/sysroot" \
    gcc-probe.c glibc-probe.c joined --installed)
bash tests/toolchain/zlib.sh "$stage/usr/bin" "$work/relocated" "$work/rb/sysroot" \
    "$source/binutils-2.42" "$work/zlib" "$work/uapi"
```

Use absolute paths for stage, work and source. The [bundle script](bundle.sh) is a host packaging operation. The local archive carries both installation trees, a file manifest, the compiler triple and the combined check. The Linux headers, glibc sysroot and Rustbox are separate inputs. The tools themselves require a compatible bootstrap host, its dynamic loader and libraries including GMP, MPFR and MPC. Do not count them toward the base Rustbox size. The separate C programs use the newly built target runtime.

The [zlib check](zlib.sh) uses external Make and Bash with the 15 library sources and two test programs in binutils 2.42. It uses explicit include directories and startup files, checks the selected assembler and linker, inspects static link maps, strips both programs and runs test/example.c. Both directions of the gzip interchange must reproduce every byte of libz.a. This is a dedicated make recipe for zlib 1.2.12. It excludes zlib configure and its full testsuite.

Run `python3 tests/rootfs/release.py "$release" --toolchain` for the local distribution archives. Use gcc-14.2.0-binutils-2.42-ARCH.tar.gz and linux-6.12.0-uapi-ARCH.tar.gz alongside the base release and ARCH/uapi.sha256 from the independent reference build. The checker compares all file hashes, both runtime archive headers, executable modes and ELF machine IDs.

Both architectures passed the build-tree and installed probes, the relocated archive check and the two zlib consumers. On ARM64 the combined check also ran after transfer from the guest to a separate Linux environment. The archive verification counted 381 toolchain files on ARM64 and 311 on x86_64, including hardlink names and excluding the manifest itself.

### Disposable ARM64 run

The ARM64 run used Linux 6.12.0, the in-tree rust-init, Debian 13 bootstrap tools, eight vCPUs, 12 GiB RAM and a memory-backed root. It reached the compiler, installation and binutils success markers and powered down. The source tarballs were checked against the GNU project release SHA-512 files. The GCC 14.2.0 tar.xz digest begins with `932bdef0cda94bac` and the binutils 2.42 tar.xz digest begins with `155f3ba14cd22010`.

To reproduce in an isolated build guest, place the full installation under /full/aarch64, a Debian arm64 build environment under /usr with /bin and /lib links, the staged rustbox-fs as /usr/bin/umount and the development packages under /deps/usr. Include gcc.sh, gcc-awk.sh, gcc-products.sh, gcc-installed.sh and binutils.sh from this directory under /tests/toolchain, [the service](guest/build.sh) at /build.sh, [the configuration](guest/init.toml) at /etc/init.toml and both release tarballs at /. To test binutils installation as well, include binutils-installed.sh in that directory. To include the combined consumer add combined.sh under /tests/toolchain, the glibc probe source at /glibc-probe.c and a gzip tar of the staged glibc tree at /sysroot.tar.gz. Require a line starting with COMBINED_PASS when using this option. Preserve executable bits. Package that directory as a Linux initramfs. The service is exclusively for an expendable VM and requests poweroff after the build. Keep the bootstrap environment and test configuration out of distributed Rustbox rootfs archives.

```sh
qemu-system-aarch64 -machine virt -accel hvf -cpu host -smp 8 -m 12288 \
  -display none -nic none -monitor none -serial stdio -no-reboot \
  -kernel "$kernel" -initrd "$image" \
  -append 'console=ttyAMA0 rdinit=/full/aarch64/usr/bin/rust-init lsm=landlock panic=1' \
  </dev/null >"$log" 2>&1
grep -F GCC_GUEST_PASS "$log"
grep -F GCC_INSTALL_PASS "$log"
grep -F 'Unmount helper completed' "$log"
grep -F BINUTILS_GUEST_PASS "$log"
grep -F 'reboot: Power down' "$log"
```

The acceleration flag above is for Apple Silicon. The one-shot service uses a 20-minute timeout to cover both builds. A slower emulator may need a longer timeout.

### glibc generator replay

Use a private copy of the glibc 2.39 source tree and copy `Versions.v`, `soversions.i` and `Versions.all` from the x86_64 build's obj directory to its top level. Their respective SHA-256 digests were `7e256175e327ad7724c182fcde6a9fdd70c7a45c4a78f13a7e1dce663c3b121a`, `8dd532c3d7259443a532b5be507858f20bdbd611e313baed7668083d23ec0957` and `ea18270fe0f2fe75c480618969d56a4c1373c2492dd185707c78fef7e90a5cc2`. Both targets consumed the same inputs.

```sh
python3 tests/toolchain/awk_generators.py "$BIN" "$GAWK53" "$SRC" awk.trace
lean --run proofs/AwkSort.lean awk.trace
python3 tests/toolchain/awk_outputs.py "$BIN/awk" "$GAWK53" "$SRC" outputs.trace
lean --run proofs/AwkOutputs.lean outputs.trace
(cd proofs && java -cp "$TLA_JAR" tlc2.TLC AwkOutputs)
rustc --edition 2024 -O tests/awk.rs -o awk-test
GAWK_SOURCE="$GAWK54_SRC" ./awk-test "$BIN/awk" "$GAWK54_SRC/gawk"
```

The generator comparison uses GNU Awk 5.3.0 and the installed GNU sort. For the full interpreter comparison build [GNU Awk 5.4.1](https://ftp.gnu.org/gnu/gawk/gawk-5.4.1.tar.xz) with the same configure flags listed above. The archive digest was `07f6f7342b7febe4313fc2c2542ad93d64fe20ad8717200109f105a826f5fd37`. The ARM64 reference build needed a serial retry under memory pressure. The older reference disagreed on shifts by 64 and 65 bits with both the previous and current Rustbox executables.

### Native development root

[Build and boot a development root](developer/README.md) from the separate archives. This tests compiler lookup, startup objects, shared libraries and the installed header trees with ordinary Makefile rules under PID 1. The scripts also rebuild the compiler's three math libraries and support a fresh Linux build in a separate run.

### Static GMP build with the packaged C compiler

Use a fresh work directory and the inputs from the relocated zlib test. Use GMP 6.3.0 with source tar.xz SHA-256 `a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898`. Keep gcc-awk.sh beside gmp.sh.

```sh
JOBS=6 bash tests/toolchain/gmp.sh "$stage/usr/bin" "$work/relocated" "$work/rb/sysroot" \
    "$work/uapi" "$source/gmp-6.3.0" "$work/gmp"
```

The [driver](gmp.sh) pins the new assembler and linker, selects the packaged startup files with -B, selects only the supplied C headers, and links the library build and tests statically. The configure probes use the staged dynamic loader and glibc. GMP uses od and Awk to scan a probe for its floating-point representation. An earlier static x86_64 probe occupied 844,464 bytes and yielded an empty answer. The host reference interpreter identified IEEE little endian on that input. Linking the small probe dynamically produced a 15,928-byte executable in a separate replay. Rustbox Awk then matched the reference. The driver now requires the IEEE little endian result before starting the library build. It selects Rustbox M4, reuses the libtool loader query helper and declares the current test directory as an Awk build root for Automake's computed .trs and .log inputs. It compares per-test results against the report totals and requires all 178 results. A separate link map checks the glibc and libgcc archives.

Keep the driver's standard output for each target. Use the following independent check on the build host.

```sh
python3 tests/toolchain/gmp-results.py gmp-6.3.0.tar.xz arm.log x86.log
```

The [checker](gmp-results.py) verifies the source archive hash and derives the C test names from seven upstream Makefile.am files. Each result includes its directory because different suites reuse test names. This regression expects the observed ARM64 skip only for tests/mpn/t-addaddmul, and expects all x86_64 tests to pass. A duplicate, a changed name and a changed skip all failed the comparison in separate ARM64 trace replays.

An earlier configure completed with an Awk diagnostic. Another run built the library but failed to report the suite without the test log inputs. A later memory-constrained attempt lost cc1 after 125 reported results. These runs are excluded. An isolated ARM64 guest with 8 GiB RAM and the in-tree PID 1 passed 177 tests with the upstream t-addaddmul skip, unmounted and powered off. The x86_64 build in an offline Linux container under Rosetta passed all 178 tests. The ARM64 run emitted each test name during the build. On x86_64 the same Rustbox Awk command collected the names from the completed build directory afterwards. All 178 saved x86_64 .trs files matched that trace. Both sets of names and results matched the pinned upstream source and expected outcomes.

## Archived reference profile

[Sortix os-test's include suite](https://www.sortix.org/os-test/include/)
generates checks from parsed POSIX declarations. For Rustbox use the
archived [POSIX utility list](../../backup/specs/posix-2024/xcu.json)
and [GNU bootstrap overlay](../../backup/specs/overlays/gnu-bootstrap.json)
to retain missing names even when there is no installed implementation.
The [inventory](spec-inventory.py) also counts matching rows from the
archived POSIX, upstream HTML and GNU option extractions. Their UAPI files
are repository-specific records, separate from the Linux kernel UAPI.
These include examples, duplicate references and incomplete clauses.
Zero rows can mean an alias, a different spelling or missing documentation.

```sh
python3 tests/toolchain/spec-inventory.py "$stage/usr/bin" > "$arch.csv"
sh tests/toolchain/bootstrap-profile.sh "$stage/usr/bin"
```

Both fresh full builds at `bf3f0eb7` matched the earlier executable hashes.
The inventories agreed on all 309 installed names, 105 of 108 bootstrap
names and 92 of 171 XCU names by literal spelling. Shell builtins and
external tools are outside the installed directory. The three absent
bootstrap names were `lex`, `yacc` and `flex++`. The overlay also mentions
`getconf` for glibc outside its 108-name list. Verify the actual build
consumer before adding a provider.

The original [Linux probe](bootstrap-profile.sh) used a reference shell and separate
comparison tools. It exits nonzero on any difference. On ARM64 and x86_64
QEMU both runs had these results against the archived expectations in
[section 4 of the runner](../../backup/scripts/run_posix_conformance.py#L306).

| Cases | Outcome on both targets |
|---|---|
| M4 debug and prefixed builtins, sed ERE, grep continuing after an input error | All four passed |
| AWK multiline printf in the JSON overlay | Passed |
| AWK multiline printf with ENVIRON in the archived Python runner | Failed on environment array access |
| find optimization level and comma | Rejected `-O2` before testing the expression |
| cmp shorter empty file | Correct status 1. Rustbox reported byte zero. A fresh C-locale GNU diffutils 3.12 build quoted the filename and described the file as empty. |
| Additional [POSIX grep](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/grep.html) fixed and empty patterns | Both passed |

At `fea86c42` five of seven overlay probes passed. The stricter archived script
variant passed four of seven. The tests cover selected observable
requirements. Existing toolchain build results stand separately.

## Production qualification

Use separate full and compact installations on each Linux target. The
[reference runner](reference-profile.sh) needs independent GNU findutils,
diffutils and patch in /usr/bin, GNU grep, Python 3, a shell and coreutils.
Use the GNU Awk 5.4.1 tree described above with its built `gawk` and
`test/` fixtures. Run from the repository root on Linux or cross-compile
the two test drivers and copy them and the test scripts into the guest.

```sh
mkdir -p "$test_bin"
for tool in awk grep; do
    rustc --edition 2024 -O "tests/$tool.rs" -o "$test_bin/$tool-test"
done
sh tests/toolchain/reference-profile.sh "$full/usr/bin" "$compact/usr/bin" \
    "$test_bin" "$GAWK54_SRC"
```

Both profiles on ARM64 and x86_64 passed the following 561 checks per
installation in diskless QEMU guests running Linux 6.12.121. Only the
four AWK binaries changed from the 54 hashes checked at `618594e8`. The
reference root used Python 3.11.2, GNU findutils 4.9.0, diffutils 3.8,
patch 2.7.6, grep 3.8 and GNU Awk 5.4.1.

| Suite | Checks per installation |
|---|---:|
| Build tools | 287 |
| Kbuild diff | 48 |
| Focused bootstrap | 32 |
| AWK differential and upstream fixtures | 35 + 12 |
| grep differential | 147 |

At `e8e747e9`, `338a341e`, `44c7be76`, `a0f71aa8`, `7a071980`,
`4ef11e3f`, `c4c4f964`, `d73ebe81`, `71516f3d`, `adec5462`, `4f1c1a91`,
`dd30826c`, `1ebb1e7a`, `f53011b3` and `2aea719d`, all four installations passed these 561 checks
with fresh musl drivers and the same reference versions. The separate
[glibc generator replay](#glibc-generator-replay) used GNU Awk 5.2.1
and the three pinned inputs. Each installation matched 22 generated
files and the version map assignments. Lean checked 257 stable rows,
23 first occurrences and 162 publication observations per installation.
These runs leave full toolchain rebuilds on this candidate open.

The initial ARM64 run with GNU Awk 5.2.1 returned `1 2` for
`rshift(1,64), lshift(1,65)`. GNU Awk 5.4.1 and Rustbox returned `0 0`.
The runner requires the pinned version to keep this check reproducible.

The focused checks include all seven bootstrap expectations, the stricter
AWK variant, environment array changes, diagnostics at an 8 KiB boundary,
expression ordering and malformed optimization levels. Both guests also
resolved a synthetic owner and group and identified the installed `sed`
and `rustbox-primitives` as static executables. The glibc 2.39
`sysd-rules.awk` output matched GNU Awk 5.3.0 byte for byte.
`gen-tunables.awk` matched after comparing unordered rows and checking
that each output's enum order agreed with its table order.

The glibc signal build exposed a separate AWK ordering error. Closing a
sort pipe sent records to stdout before a buffered library name in
`Versions.def`. AWK now flushes earlier writes first. The focused check
opens the same command twice. [Lean](../../proofs/AwkSort.lean) proves
order preservation for a model of successful writes and closes and
checks both headers and trailers around 257 stable rows and 23 unique
keys. The old x86_64 executable failed this trace check.

Both profiles on both targets passed the generator and publication
replays against GNU Awk 5.2.1, including 22 generated files and 162
publication observations. Full x86_64 also passed against 5.3.0. Using
5.4.1 for these generators instead failed on `gen-tunables.awk`.
For `BEGIN{printf "[%s][%s]",v[1],v[1]}`, 5.4.1 printed `[][0]` while
5.3.0 and Rustbox printed `[][]`. Keep the interpreter and generator
references distinct.

In x86_64 Linux containers both profiles passed 287 build-tool checks
each, including the new split ELF dynamic table and find cases. The
reference tools were GNU findutils 4.9.0, diffutils 3.10 and patch 2.7.6.
The focused EOF text uses the GNU diffutils 3.12 C-locale expectation.

| Change | Scope |
|---|---|
| AWK | Programs that reference `ENVIRON` get a writable snapshot of the caller's environment. Use a minimal environment for untrusted scripts. Changes stay inside the interpreter. |
| find | Explicit `-O0` and `-O1` prioritize names, `-O2` also prioritizes type checks, and higher levels add local cost and type heuristics. Only adjacent tests within the same Boolean operator can swap. The default preserves input order. This covers a subset of GNU's optimizer. |
| Account names | Read the requested local passwd and group tables before the search starts. Remote identity providers remain outside this profile. |
| cmp | Shared byte scans track line endings across buffers. Shared quoting renders EOF names in the C locale. |
| file | For regular files without explicit byte limits, a missing ELF dynamic table can be read from the same descriptor with a skip of up to 4 MiB and a table of up to 64 KiB. If neither the table nor an interpreter is available to establish linkage for a file with PT_DYNAMIC, omit the linkage claim. |

| Linux musl | Full bytes, 309 names | Compact bytes, 308 names |
|---|---:|---:|
| ARM64 | 5,530,032 | 5,060,088 |
| x86_64 | 6,511,672 | 6,014,536 |

These tests exercise selected consumers. Complete toolchain rebuilds and
whole-command proofs remain separate release requirements.
