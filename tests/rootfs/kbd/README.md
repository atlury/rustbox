# Optional Linux virtual console overlay

The base Rustbox install stays unchanged. This overlay selects 13 upstream
[kbd](https://kbd-project.org/) executables and 3 PSF aliases from Alpine
3.22 [kbd](https://pkgs.alpinelinux.org/package/v3.22/main/x86_64/kbd)
and four compressed assets from
[kbd-misc](https://pkgs.alpinelinux.org/package/v3.22/main/aarch64/kbd-misc)
2.7.1-r1. These are external Linux binaries outside Rustbox's Rust proofs.
The image needs gzip on PATH to read the compressed assets.

From the project root, build a tar.gz overlay for a private rootfs staging tree.

```sh
arch=aarch64  # or x86_64
cache=target/providers
python3 tests/rootfs/kbd/provider.py "$arch" "$cache" "target/kbd-$arch.tar.gz" --fetch
```

Omit `--fetch` to build offline using the versioned APK paths in
[SHA256SUMS](SHA256SUMS) relative to the cache. The shared provider checks
the package hashes and ELF target. Use `--shared-musl` when the image already
supplies the matching musl loader and libc link. The default includes both.
Repeat `--keymap` to select XKB map basenames and `--font` to select PSFU
font basenames. Defaults are us, de, default8x16 and lat9w-16. Files retain
Alpine paths under bin, usr/bin, usr/sbin and usr/share.

Measured bytes with the default maps and fonts, excluding existing Rustbox
tools. Packed size can vary with host compression libraries.

| Target | Regular files | Packed | Regular files sharing musl | Packed sharing musl |
| --- | ---: | ---: | ---: | ---: |
| aarch64 | 1,747,314 | 585,519 | 1,023,834 | 168,514 |
| x86_64 | 1,142,650 | 562,417 | 480,530 | 149,649 |

## Guest checks

Use a staged Rustbox usr/bin and the trusted local Alpine fixture packages
listed in [nine.py](../nine.py), with the same musl version as the lock.
The host needs cpio and qemu-system for the selected CPU.

```sh
python3 tests/rootfs/kbd/boot.py "$arch" "$stage/usr/bin" "$packages" "$cache" "target/kbd-$arch.log"
```

The harness checks repeat packaging for byte equality and boots a disposable
TCG guest with virtio-gpu, serial output, no NIC and no host console or disk
passthrough. Run init.sh only through this guest harness.

Both targets returned KBD_PASS on Alpine 6.12.121-0-virt. The checks cover
VT switching, allocation and child tty, keyboard mode, meta and caps flags,
US → German → US keycode readback, PSF Unicode table reconstruction,
4,096 glyph bytes read back from the kernel and font dimensions. Rustbox
tty, stty, reset, clear and gzip run alongside kbd. Physical keyboards,
visible display quality, graphical sessions and additional locales remain
untested.
