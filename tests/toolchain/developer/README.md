# Native C development root

Start from the verified archives described in the [toolchain tests](../README.md). The host needs Bash, bsdtar, gzip, Python 3 and QEMU. Build the guest for its own architecture. Use `aarch64` or `x86_64` as `arch`. On an Apple Silicon host set `HVF=1` for hardware acceleration of the ARM guest.

The [assembler](../developer.sh) stages the full Rustbox root with zpk, GCC 14.2.0, binutils 2.42, the exported Linux 6.12 UAPI, the glibc 2.39 libraries, headers, loader and ldconfig. Normal command lookup keeps the Rustbox links, including ldd, ar, ranlib, nm, objcopy and strip. GCC and binutils retain their /usr/local trees. A relative usr/lib link selects the 64-bit startup objects. This root supports one ABI at a time.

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
