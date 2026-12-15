# Native C development root

Start from the verified archives described in the [toolchain tests](../README.md). The host needs Bash, bsdtar, gzip, Python 3 and QEMU. Build the guest for its own architecture. Use `aarch64` or `x86_64` as `arch`. On an Apple Silicon host set `HVF=1` for hardware acceleration of the ARM guest.

The [assembler](../developer.sh) stages the full Rustbox root with zpk, GCC 14.2.0, binutils 2.42, the exported Linux 6.12 UAPI, the glibc 2.39 libraries, headers and loader. Older release archives without native ldconfig and addr2line use glibc and binutils providers. Normal command lookup keeps the Rustbox links, including ldconfig, addr2line, ldd, ar, ranlib, nm, objcopy and strip. GCC and binutils retain their /usr/local trees. A relative usr/lib link selects the 64-bit startup objects. This root supports one ABI at a time.

## Inputs

Gather six bootstrap files on a Debian Linux builder of the target architecture. Use an empty path for seed. The final external files from this tree are Bash, Make and Bash's libtinfo. The other three allow the original compiler to run while building their replacements.

```sh
mkdir "$seed"
tar -chf - -C / usr/bin/bash usr/bin/make \
    lib/"$arch"-linux-gnu/lib{tinfo.so.6,gmp.so.10,mpfr.so.6,mpc.so.3} |
    tar -xf - -C "$seed"
```

Use a directory named by sources with gmp-6.3.0.tar.xz, mpfr-4.1.0.tar.bz2 and mpc-1.2.1.tar.gz. Verify the GMP hash from [the GMP test](../README.md#static-gmp-build-with-the-packaged-c-compiler). Compare the other two files with the SHA-512 values from contrib/prerequisites.sha512 in the GCC 14.2.0 source archive. The versions in that file are available from [GCC infrastructure](https://gcc.gnu.org/pub/gcc/infrastructure/).

## Build and replay

Run from the Rustbox checkout. Use fresh output directories. Extract linux-6.12.0-ARCH.tar.gz to fixture. No guest has a network adapter or a shared filesystem. The boot driver uses a temporary one-shot service under the in-tree PID 1. The archive for installation omits the test service and its data.

```sh
t=tests/toolchain
bash "$t/developer.sh" "$arch" "$release" "$seed" "$seed" "$work/bootstrap"
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/bootstrap" "$work/build" "$sources"
python3 "$t/developer/collect.py" "$arch" "$work/build" "$work/math"
bash "$t/developer.sh" "$arch" "$release" "$seed" "$work/math" "$work/final"
python3 -B "$t/developer/verify.py" "$arch" "$release" "$seed" "$work/math" "$work/final/developer.tar.gz"
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/final" "$work/replay"
```

Install from **developer.tar.gz** into a fresh, case-sensitive Linux filesystem. The intermediate root directory is incomplete on its own. The assembler streams the header archive into both the installation archive and the newc image. Staging the Linux headers as ordinary files on a case-insensitive volume lost eight names, including xt_MARK.h. A trial newc without the parent directories also failed. The boot test now checks every header against the original manifest inside the guest. The host checker compares every file and link with its declared provider and rejects a byte-identical copy of any bootstrap math library.

The math build runs configure, Make and install for shared libraries. It checks the loaded paths and runs a 256-bit complex arithmetic probe before and after stripping. A fresh, serial-checked 16 MiB guest disk holds the output. The collector compares the complete archive hash against the serial log, requires a zero tail and checks the ELF types and architectures. The final guest checks the loader's library names and paths against Rustbox ldd for six binaries, resolves dynamic symbols immediately, verifies startup object selection, and uses a normal Makefile to run native C, pthread and thread-local storage probes. These probes do not cover every compiler option or the upstream MPFR and MPC test suites.

## Rebuild the test kernel

Use a gzip tar archive named kernel.tar.gz with a clean Linux 6.12.0 source directory named kernel. This mode requests 8 GiB RAM. The build and its fresh 64 MiB result image stay separate from the boot kernel. The [guest driver](../../module-tools/guest.sh) confines PATH to /usr/bin and checks that Perl and Python are absent. The product check rejects diagnostic failures even if Make exits successfully.

```sh
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/final" "$work/linux" "$sources/kernel.tar.gz"
python3 "$t/developer/collect.py" "$arch" "$work/linux" "$work/products"
bash "$t/developer/reboot.sh" "$arch" "$fixture" "$work/products" "$work/rebuilt"
lean --run proofs/Namespaces.lean "$work/rebuilt"/*/serial.log
lean --run proofs/ModuleLifetime.lean "$work/rebuilt"/*/serial.log
```

The replay reads the original full and compact guest fixtures, replaces their module trees with the new build, compares each newc entry against the expected content and mode, and uses the new kernel for four isolated disk and swap boots. Use the serial logs and GOAL.md for the scope that actually passed.

An optional fifth argument to reboot.sh names a directory with fresh full and compact installations in subdirectories named full and compact. This mode replaces the fixture's Rustbox executables, checks all command links, and retains the fixture's zpk and package data. The guest probe checks the parameters that PID 1 passed to brd against sysfs before removing it. It also verifies that repeated f and F directives preserved or replaced contents and changed owner, group and mode. The host requires RUSTBOX_INIT_PASS in each of the four logs.

For x86_64 use the libelf-enabled developer stage below. The driver sets SMP with NR_CPUS=8, allows six hours for the one-shot service and splits the trusted source archive into smaller gzip tar inputs on the host. The guest runs Rustbox tar and sha256sum on each group before Make. The collector expects the tested Linux 6.12 tree with 86,618 regular files. This only checks regular file contents against the supplied archive. Verify the input separately.

For a larger configuration set `EXTENDED_MODULES=1` for both boot.sh and reboot.sh. Pass `--extended` after the output directory to collect.py. [The additional config](../../module-tools/extended.config) selects filesystem, network and block drivers. The collector checks the 26 module paths and the requested configuration. In both configurations it checks the exact modules.order membership and verifies transitive dependencies and loading order against the modules' own direct depends fields. Extended replay replaces the guest test executable as well as the modules and requires the Linux musl Rust target and Lean. It checks a three-level chain through modprobe, lsmod, /proc/modules and sysfs under the new kernel. Keep the separate namespace and FAT trace checks above.

The [extended guest probe](../../module-tools/extended.rs) also walks the installed modules.order. It resolves vfat, bridge and virtio_net by exact or wildcard aliases and the other modules by name. For each request it checks the dry-run plan against direct modinfo dependencies, compares lsmod with /proc/modules, checks the loaded modules in sysfs and removes only the additions in reverse order. The guest must return to its initial module set between requests. Each of the four logs must include `RUSTBOX_EXTENDED_PASS 26 modules`. This measures loading and unloading. Exercising the hardware behind every driver is separate.

## Native binutils 2.42

Use the same final stage as for the kernel. The [guest](binutils-build.sh) verifies the release tarball before extracting it. The selected tools use C. Configure uses CXX=no for libtool and MAKEINFO=false with the manual targets excluded. Neither the bootstrap g++ nor the Debian awk adapter is required here. The collector reads the stopped guest’s 64 MiB result disk and checks eight exported executables against the serial hashes and ELF target.

```sh
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/final" "$work/binutils" "$sources/binutils-2.42.tar.xz"
python3 -B "$t/developer/collect.py" "$arch" "$work/binutils" "$work/tools"
bash "$t/developer/replace-tools.sh" "$work/final" "$work/tools" "$work/rebuilt-tools"
python3 -B "$t/developer/verify.py" "$arch" "$release" "$seed" "$work/math" "$work/rebuilt-tools/developer.tar.gz" --binutils "$work/tools"
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/rebuilt-tools" "$work/probe-tools"
grep BINUTILS_REPLAY_PASS "$work/probe-tools/serial.log"
```

For a stage with x86_64 libelf, supply the libelf prefix immediately before `--binutils`. Use the rebuilt-tools directory as the next development stage. The replacement script preserves hard links within its private copy, including target aliases and ld.bfd. Command lookup still uses the Rustbox ELF applets in /usr/bin. The guest checks all eight hashes under /usr/local/bin and the assembler and linker paths selected by GCC. Other files, including ranlib in /usr/local/bin, come from the original installation.

The collector, replacement script and archive verifier share an [ELF target check](architecture.py). Repeat the following with the other architecture's collected tools in `other_tools` and a fresh output path on each target. This catches a consistent but wrong set of input hashes before copying the stage. The verifier also checks the ELF machine in the resulting archive independently of the source hashes.

```sh
if bash "$t/developer/replace-tools.sh" "$work/final" "$other_tools" "$work/wrong-target" 2>"$work/rejected.log"; then
    exit 1
fi
grep -F "expected $arch ELF64 executable" "$work/rejected.log" && test ! -e "$work/wrong-target"
```

## Build glibc and its Python prerequisite under PID 1

Place [Python-3.14.7.tgz](https://www.python.org/ftp/python/3.14.7/Python-3.14.7.tgz) and [glibc-2.39.tar.xz](https://ftp.gnu.org/gnu/libc/glibc-2.39.tar.xz) in `$sources`. Both guests check the CPython archive against SHA-256 `62859805f6fdf25e2bcbf3fa3217801e1996887ca33e6a2af80674bdfa2dbe07`. Use the development stage with the rebuilt binutils above.

```sh
py=$sources/Python-3.14.7.tgz
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/rebuilt-tools" "$work/python" "$py"
python3 -B "$t/developer/collect.py" "$arch" "$work/python" "$work/interpreter"
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/rebuilt-tools" "$work/glibc" \
    "$sources/glibc-2.39.tar.xz" "$py" "$work/interpreter"
python3 -B "$t/developer/collect.py" "$arch" "$work/glibc" "$work/sysroot" \
    --glibc "$release" "$work/interpreter"
```

The [interpreter build](python-build.sh) needs no installed Python. It builds the upstream interpreter with static extension modules for the glibc generators, without pip or test modules. It passes the generated makesetup program to sed as an explicit expression so sed can pin its literal read operand. To regenerate the two expected hashes, run the template preparation in that script on Linux using GNU sed and the original Modules/makesetup. Hash Makefile and config.c after running the generator in the check directory. This exercises a fixed module selection independent of the configure probes.

The [next boot](glibc-build.sh) supplies only the collected interpreter and the upstream Lib directory for Python. The temporary configure copy accepts the Rustbox Awk and Bison banners as in the [restricted build](../README.md#glibc-239). GNU objdump and readelf in /usr/local/bin provide reference results for the Rustbox commands. Check each named upstream test result because Make can succeed after a failed test. The collector checks the installed files against the serial digests and checks paths, modes, symlink targets and header contents against the previous sysroot. The development root retains the previous libc until the new archive is selected for a fresh installation. Neither Python nor its source tree is added to the base packages.

For x86_64, use the stage with the collected C/C++ installation, eight rebuilt binutils programs and libelf. The initial C-only compiler emitted a writable .eh_frame in the same translation unit as the read-only signal trampoline. This caused GAS to stop in libc_sigaction.os. The [build driver](../glibc.sh) now checks the combination in a small PIC object with asynchronous unwind tables enabled. The collector requires X86_UNWIND_PASS in addition to the eight upstream test reports. A g++ driver in the guest must belong to the replayed installation.

### Focused glibc signal build

To check the actual object before starting a complete rebuild, boot with
the same source archives, interpreter and developer stage. Preserve the
toolchain hard links if copying a stage. GCC must select the checked
assembler and linker.

```sh
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/rebuilt-tools" \
    "$work/signal" "$sources/glibc-2.39.tar.xz" "$py" "$work/interpreter" --signal
```

This diskless boot runs the normal compiler and configure checks, then
builds `csu/subdir_lib` before `signal/subdir_lib` to generate the x86_64
`ucontext_i.h` dependency. GNU readelf checks that the new
`signal/libc_sigaction.os` has read-only unwind data. GNU nm checks that
the object defines `__libc_sigaction`. The [test](glibc-signal.c) links
this object with the staged static libc and checks installing, querying,
receiving and restoring a SIGUSR1 handler. Require `SIGNAL_PASS` with
the target architecture and a clean shutdown. This mode produces no
sysroot and cannot satisfy the full build collector.

## Separate x86_64 build in an isolated Linux environment

This path measures the staged tools in a Linux container. Track it separately from a guest build. Use a fresh workspace, read-only /usr containing only the staged compiler, libraries and applets, no network and an empty writable /opt. For a merged /usr tree, stage the contents of lib64 in usr/lib64, sbin in usr/sbin and use the relative libgcc_s.so.1 target ../local/lib64/libgcc_s.so.1 there. The builder uses the container's /etc and kernel. The guest checks above run with their own PID 1.

For math, place the three source archives, math.sh and [gcc-awk.sh](../gcc-awk.sh) together in the workspace and run `bash math.sh --archive >serial.log 2>&1`. If /etc/ld.so.conf exists, the adapter handles the precise libtool awk command for Debian's loader includes. Setting AWK alone left an error because libtool also invokes awk by name. Both the configured prefix /opt/math and the workspace need to be fresh.

Linux's x86 objtool build needs libelf headers and a library. The [dependency build](objtool-deps.sh) uses the zlib sources of binutils 2.42 and [elfutils 0.190](https://sourceware.org/elfutils/ftp/0.190/elfutils-0.190.tar.bz2), SHA-256 `8e00a3a9b5f04bc1dc273ae86281d2d26ed412020b391ffcc23198f10231d692`. Check the sources before building. This produces a private copy of libelf for host tools, without installing it in the development root. The script disables optional C++ probes and automake dependency tracking for the one-shot C build.

Start in a separate fresh workspace with these two extracted source directories, the Linux source tree named kernel, the two scripts below and guest.sh, guest-products.sh and guest.config from tests/module-tools. The kernel source should match the input archive before invoking the build. For the SMP configuration run

```sh
bash objtool-deps.sh binutils-2.42 elfutils-0.190 deps
export HOSTCFLAGS="-I$PWD/deps/prefix/include"
export HOSTLDFLAGS="-L$PWD/deps/prefix/lib -Wl,-rpath,$PWD/deps/prefix/lib"
printf '%s\n' CONFIG_SMP=y CONFIG_NR_CPUS=8 >>guest.config
PATH=/usr/bin:/sbin bash kernel.sh --archive >serial.log 2>&1
```

For the extended x86_64 container build append tests/module-tools/extended.config to guest.config before allnoconfig, alongside the SMP settings above. A staged developer root with the checked libelf headers and library already installed can use its normal compiler search paths. Collect with `python3 -B tests/toolchain/developer/collect.py x86_64 "$run" "$products" --archive --extended`. The archive mode checks the extended outputs without claiming a build under PID 1. Boot those products separately with `EXTENDED_MODULES=1` as above.

To ship the x86_64 host dependency in the developer package, copy the checked deps/prefix directory out of the builder as `$elf`. Keep the libelf.so.1 and header file modes. Pass it as a sixth argument to both the assembler and verifier.

```sh
bash "$t/developer.sh" x86_64 "$release" "$seed" "$work/math" "$work/with-elf" "$elf"
python3 -B "$t/developer/verify.py" x86_64 "$release" "$seed" "$work/math" "$work/with-elf/developer.tar.gz" "$elf"
bash "$t/developer/boot.sh" x86_64 "$fixture/kernel" "$work/with-elf" "$work/probe-elf"
grep OBJTOOL_LIBELF_PASS "$work/probe-elf/serial.log"
```

The guest links with -lelf without environment overrides and reads a fresh x86_64 object. This covers libelf consumption independently from the kernel build. The kernel build in the container uses the explicit private prefix.

For either workload copy serial.log and its math.tar.gz or kernel-out.tar.gz to a fresh output directory on the host. Run `python3 -B tests/toolchain/developer/collect.py x86_64 "$run" "$products" --archive`. The archive path checks length, digest, member list and ELF machine type. It does not check guest startup, poweroff or a result disk. The normal collector still requires those checks.

## Build GCC with a temporary C++ seed

The C-only stage lacks the C++ compiler needed to build GCC itself. This test adds a Debian GCC 14 C++ driver, frontend, static C++ library and headers to the disposable guest. The ARM64 run used the guest-built glibc and eight binutils replacements described above. The guest needs 16 GiB RAM and a fresh 256 MiB result disk. Set deb to the root of a matching Debian toolchain and cxx to a fresh seed directory.

```sh
triple=$arch-linux-gnu
mkdir "$cxx"
cp "$deb/usr/bin/$triple-g++-14" "$cxx/driver"
cp "$deb/usr/libexec/gcc/$triple/14/cc1plus" "$cxx/"
cp "$deb/usr/lib/gcc/$triple/14/libstdc++.a" "$cxx/"
cp -R "$deb/usr/include/c++/14" "$cxx/headers"
cp -R "$deb/usr/include/$triple/c++/14" "$cxx/target"
for lib in libisl.so.23 libz.so.1 libzstd.so.1; do
    cp -L "$deb/usr/lib/$triple/$lib" "$cxx/"
done
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/rebuilt-tools" "$work/gcc" \
    "$sources/gcc-14.2.0.tar.xz" "$sources" "$cxx"
python3 -B "$t/developer/collect.py" "$arch" "$work/gcc" "$work/compiler"
```

The [guest](gcc-build.sh) checks the four source digests, generates gmp.h for the native ABI and uses the source headers for MPFR and MPC. It matches the C compiler's non-PIE default when using the Debian seed. The normal GCC driver runs with WITH_CXX=1 and bootstrap disabled. Installed C and C++ probes check compiler paths, the libgcc archive and the loaded libstdc++ path. The C++ program sorts in a thread and throws and catches a value. Only installed usr/local files go to gcc-out.tar.gz. The collector checks the disk and archive hashes, individual digests, link destinations and ELF architecture. This is a single build with an external seed. Rebuilding GCC from that result in a fresh guest remains a separate qualification.

## Rebuild GCC with the installed compiler

Use the collected compiler in a fresh developer root. The stage takes the whole GCC installation from gcc-out.tar.gz and retains binutils from the toolchain package. Apply the eight guest-built replacements as before. For an x86_64 guest with libelf, add its prefix before the first option to both developer.sh and verify.py.

```sh
stage_compiler() {
    bash "$t/developer.sh" "$arch" "$release" "$seed" "$work/math" "$work/$2-base" --gcc "$work/$1" &&
    bash "$t/developer/replace-tools.sh" "$work/$2-base" "$work/tools" "$work/$2" &&
    python3 -B "$t/developer/verify.py" "$arch" "$release" "$seed" "$work/math" \
        "$work/$2/developer.tar.gz" --binutils "$work/tools" --gcc "$work/$1"
}
stage_compiler compiler native
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/native" "$work/rebuild" \
    "$sources/gcc-14.2.0.tar.xz" "$sources"
python3 -B "$t/developer/collect.py" "$arch" "$work/rebuild" "$work/compiler2" --gcc "$work/compiler"
stage_compiler compiler2 native2
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/native2" "$work/replay2"
grep GCC_REPLAY_PASS "$work/replay2/serial.log"
```

The guest verifies each installed compiler file, runs the [C++ test](probe.cc) and checks the loaded runtime before building. It rejects a leftover /opt/cxx. The collector ties the run to the input manifest, checks the entire output against the guest hashes and compares both installations for paths, modes and links. It reports how many regular files stayed byte-identical. A successful rebuild alone does not establish reproducible binaries or a three-stage GCC bootstrap.

## Three-stage bootstrap

To exercise the upstream GCC bootstrap, supply the same native stage and add the bootstrap argument. The stage already includes a complete C++ compiler.

```sh
bash "$t/developer/boot.sh" "$arch" "$fixture/kernel" "$work/native" "$work/three" \
    "$sources/gcc-14.2.0.tar.xz" "$sources" --bootstrap
python3 -B "$t/developer/collect.py" "$arch" "$work/three" "$work/bootstrapped" --bootstrap "$work/compiler"
```

This runs make bootstrap with -O0 -g0 -pipe for stage one and -Os -g0 -pipe for the later stages and target libraries. It disables GCC's default bootstrap-debug configuration. The driver requires GCC's successful stage comparison and checks the names and SHA-256 digests of at least 500 compiler objects per stage, excluding generated cc*-checksum.o files. The collector requires these results alongside the normal install and runtime checks. This profile still uses the limited C and C++ configuration from [gcc.sh](../gcc.sh).

## Debug stage-one archive

The first ARM64 bootstrap failed at libbackend.a when the ar writer limited output to 256 MiB. To test that exact workload independently of the compact bootstrap, use a disposable copy of the GCC guest driver with the current rustbox-elf in /usr/bin. Keep the second guest-built compiler, --enable-bootstrap, --without-build-config and the same release sources. In the build directory produced by gcc.sh, use the following stage-one target and checks in place of the bootstrap, comparison and install steps. Leaving STAGE1_CFLAGS unset selects GCC's upstream -g default.

```sh
flags='-Os -g0 -pipe'
make -j6 stage1-bubble "BOOT_CFLAGS=$flags" "CFLAGS_FOR_TARGET=$flags" "CXXFLAGS_FOR_TARGET=$flags"
[[ $(<stage_current) == stage1 && $(<stage_last) == stage1 ]]
size=$(stat -c %s gcc/libbackend.a)
((size > 268435456))
ar t gcc/libbackend.a >../members
count=$(wc -l <../members)
((count >= 300))
test -x gcc/cc1 && test -x gcc/cc1plus || exit 1
echo 'int main(void) { return 0; }' >../check.c
gcc/xgcc -B"$PWD/gcc/" -c ../check.c -o ../check.o
test -s ../check.o
echo "GCC_BACKEND_BYTES $size"
echo "GCC_DEBUG_STAGE1_PASS $count"
```

Run the checks with Bash and errexit enabled. Require both markers and a clean poweroff. This diagnostic does not produce an installation disk and must stay separate from the compiler collector.

## Runtime dependencies

The [runtime inventory](runtime.py) separates direct musl references from versioned imports of the external developer tools. Run from the repository root with a fresh output directory, an absolute path to the existing developer root and the full staged usr/bin. Use the same Rust compiler as the staged release. The linker wrapper adds a cross-reference map to the normal build. The inventory requires all 14 resulting binaries to match the installation byte for byte.

```sh
set -eu
work=$(mktemp -d)
export RUSTBOX_LLD="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld"
export RUSTBOX_LLVM_LIB="$(rustc --print sysroot)/lib"
ln -s "$PWD/tests/toolchain/developer/runtime-linker.py" "$work/rust-lld"
export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="$work/rust-lld"
export CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER="$work/rust-lld"
export RUSTC_WRAPPER="$PWD/tests/archive-codecs/strict.py"
make release TARGET="$arch-unknown-linux-musl" TARGET_DIR="$work/build"
READELF=llvm-readelf python3 tests/toolchain/developer/runtime.py "$root" "$stage/usr/bin" \
  "$work/build/$arch-unknown-linux-musl/release" > "$work/$arch.json"
```

| Measured interface | ARM64 | x86_64 |
| --- | ---: | ---: |
| Distinct musl symbols referenced from Rust codegen objects across the full installation | 166 | 166 |
| bc including dc | 26 | 26 |
| rust-init | 107 | 107 |
| rustbox-primitives | 123 | 123 |
| Distinct GLIBC symbol and version pairs in the selected developer executables | 344 | 345 |
| Bash | 226 | 227 |
| GNU Make | 145 | 141 |

The developer set comprises Bash, Make, zpk, gcc, cc1, collect2, as, ld, ar, objcopy and readelf. Zpk contributes no versioned GLIBC imports in these images. The JSON includes the interpreter and direct shared library dependencies of each executable. These counts omit indirect dependencies, runtime lookups and libc-internal calls. One variadic syscall entry can cover many kernel operations. The two columns measure observed demand and provide no completeness guarantee for a replacement C library.

A small experiment can start with bc and dc in a separate build. Compare the same arithmetic and failure cases, startup, memory use and installed size against the musl release. Evaluate [c-ward](https://github.com/sunfishcode/c-ward) and [relibc](https://github.com/redox-os/relibc) before introducing any new ABI implementation. Neither candidate has passed Rustbox qualification. Retain the glibc loader and libraries for the existing toolchain until versioned symbols, calling conventions, data layouts and full build workloads have independent coverage.
