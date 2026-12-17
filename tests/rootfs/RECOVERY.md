# Optional ext filesystem recovery overlay

This separate Linux provider packages five upstream programs for systems that need ext2/3/4 creation, checking, repair and resizing. It adds no code to the Rustbox binaries. `--partprobe` includes the GNU Parted partition reporter. The overlay is a root-relative tar archive. It does not install into the host.

## Build and test

From the repository root, choose `arch=aarch64` or `arch=x86_64`. Set `packages` to the matching local Alpine fixture directory used by [nine.py](nine.py). It supplies the test kernel and BusyBox. None of the fixture libraries enter this guest.

```sh
work=$(mktemp -d)
python3 tests/rootfs/recovery-provider.py "$arch" "$work/cache" "$work/ext.tar.gz" --fetch --partprobe
python3 tests/rootfs/recovery-provider.py "$arch" "$work/cache" "$work/again.tar.gz" --partprobe
cmp "$work/ext.tar.gz" "$work/again.tar.gz"
python3 tests/rootfs/recovery-guest.py "$arch" "$work/ext.tar.gz" "$packages" "$work/serial"
python3 tests/rootfs/test_providers.py
```

Omit `--partprobe` on both builds for the smaller archive. Fetch populates the full [lock file](recovery.sha256) for one target. Offline builds read only the selected packages. The [shared helper](providers.py) uses Python 3.9+ and curl for explicit fetches. It verifies each package before reading selected regular files, rejects ELF architecture mismatches, generates only declared symlinks and runs no package scripts. Archives use sorted names, root ownership, normalized modes and timestamps. Two builds with the same Python and compression runtime produced identical bytes. These are repackaged binaries, without an independent source rebuild.

Programs and six `mkfs.ext[234]` and `fsck.ext[234]` aliases live in `usr/bin`. The checker frontend searches PATH for its filesystem helpers. The seven shared libraries live under `usr/lib` by SONAME, the loader and libc link under `lib`, and mke2fs configuration under `etc`. Partprobe adds two shared libraries. Merge only into a compatible staging tree. Check for conflicting library versions, especially on glibc systems. Shared identical musl files need storage only once. Use `providers.install` for conflict checks in a private staging tree.

| Target | Base regular bytes | Base gzip bytes | With partprobe regular bytes | With partprobe gzip bytes |
| --- | ---: | ---: | ---: | ---: |
| ARM64 | 2,737,845 | 1,131,154 | 3,540,597 | 1,423,673 |
| x86_64 | 2,226,493 | 1,113,289 | 2,878,077 | 1,408,719 |

Both variants passed on each architecture in QEMU TCG without a disk or NIC. [The guest](recovery-guest.sh) creates, labels, checks, shrinks and grows 24 MiB filesystems to 16 and 32 MiB on tmpfs. `EXT_RECOVERY_PASS` checks all three types. `EXT_REPAIR_PASS` requires an ext2 bitmap disagreement, fsck status 4 with an unchanged image in read-only mode, e2fsck status 1 for correction and a clean recheck. `PARTPROBE_PASS` checks a synthetic DOS image with `partprobe -d -s` and compares every byte. The separate [torn-write tests](../release-mir/README.md#compression-semantics-and-live-module-effects) use this provider for offline repair on disposable two-group ext4 disks. All 16 torn primary superblocks recovered and all 16 controls with damaged backups were rejected. Online resizing, kernel partition refresh, physical devices, repair while mounted and general crash recovery remain unqualified. The upstream tools retain their normal device capabilities.

## Provenance

All 24 [Alpine 3.22 main](https://dl-cdn.alpinelinux.org/alpine/v3.22/main/) APKs passed offline `apk verify` with the architecture keys from Alpine 3.25.0, apk-tools 3.0.11, image digest `sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc`. To recheck in Alpine with a trusted keyring, run `apk --no-network --arch "$arch" --keys-dir "/usr/share/apk/keys/$arch" verify "$cache/$arch"/*.apk` on a dedicated cache. Review signatures and package versions before updating SHA-256 pins. Existing pins authenticate the selected bytes against the repository's reviewed manifest.

| Input | Alpine package license metadata and source recipe |
| --- | --- |
| [e2fsprogs](https://pkgs.alpinelinux.org/package/v3.22/main/x86_64/e2fsprogs), [extra](https://pkgs.alpinelinux.org/package/v3.22/main/aarch64/e2fsprogs-extra), libs, libcom_err 1.47.2-r2 | [GPL-2.0-or-later, LGPL-2.0-or-later, BSD-3-Clause, MIT](https://gitlab.alpinelinux.org/alpine/aports/-/tree/13f83cd1a99fa6ea58c6f8c3538971f2fb9ac634/main/e2fsprogs) |
| [util-linux-misc](https://pkgs.alpinelinux.org/package/v3.22/main/x86_64/util-linux-misc), libblkid, libmount, libuuid 2.41.6-r1 | [Mixed GPL, LGPL, BSD, MIT and public domain](https://gitlab.alpinelinux.org/alpine/aports/-/tree/b91fb14e28957c6f5a13c02eb9ec136c82ebd50e/main/util-linux). libblkid and libmount LGPL-2.1-or-later, libuuid BSD-3-Clause |
| libeconf 0.6.3-r0 | [MIT](https://gitlab.alpinelinux.org/alpine/aports/-/tree/1e0aa723fba50417893fe5f6cf72f76d044b8192/main/libeconf) |
| musl 1.2.5-r13 | [MIT](https://gitlab.alpinelinux.org/alpine/aports/-/tree/ddaf59b84bc6983a37d6e24d2210c2c4791642bb/main/musl) |
| parted 3.6-r2 | [GPL-3.0-or-later](https://gitlab.alpinelinux.org/alpine/aports/-/tree/33283848034c9885d984c8e8697c645c57324938/main/parted) |
| device-mapper-libs 2.03.32-r0 | [GPL-2.0-or-later, LGPL-2.1-or-later, BSD-2-Clause](https://gitlab.alpinelinux.org/alpine/aports/-/tree/cac22b1b3bd0fb3cda7e0d7d9d011f1fa5512dfd/main/lvm2) |

The generated test overlays exclude source trees and notices. Review the upstream file-level terms and prepare corresponding source and notices for redistribution.
