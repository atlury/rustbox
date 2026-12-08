# Rustbox Applet Security Policy (Generated)

> Generated deterministically from `specs/applet-security-manifest.json` by `scripts/gen_security_manifest.py`.
> Do not hand-edit this document.

## Summary

- **Policy version:** `phase-7-releasable`
- **Total registered applets:** `278`
- **Dispatch aliases:** `1`

## Build Profiles

| Profile | Release? | Families | Applet Count |
| --- | --- | --- | ---: |
| `kernel-builder` | yes | `fam-coreutils`, `fam-pagers`, `fam-sys-util`, `fam-archives`, `fam-kernel-build`, `fam-file-magic` | 240 |
| `modern-storage` | yes | `fam-coreutils`, `fam-pagers`, `fam-sys-util`, `fam-storage`, `fam-acl-attr`, `fam-namespaces-admin` | 197 |
| `rustbox-target` | yes | `fam-coreutils`, `fam-pagers`, `fam-sys-util`, `fam-archives`, `fam-kernel-build`, `fam-file-magic`, `fam-storage`, `fam-acl-attr`, `fam-namespaces-admin` | 278 |
| `audit-all` | no (CI-only) | `fam-coreutils`, `fam-pagers`, `fam-sys-util`, `fam-archives`, `fam-kernel-build`, `fam-file-magic`, `fam-storage`, `fam-acl-attr`, `fam-namespaces-admin` | 278 |

## Syscall Effect Classes

| Syscall Profile | Applet Count |
| --- | ---: |
| `pure-filter` | 43 |
| `filesystem-reader` | 117 |
| `filesystem-writer` | 31 |
| `build-tool` | 29 |
| `archive-tool` | 23 |
| `process-inspector` | 11 |
| `block-inspector` | 4 |
| `block-mutator` | 11 |
| `mount-admin` | 9 |

## Privileged Applets (`root-required` / `root-optional`)

| Applet | Privilege | Syscall Profile | Landlock | Effects | Execution |
| --- | --- | --- | --- | --- | --- |
| `blkdiscard` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `blkid` | `root-optional` | `block-inspector` | `read-only-inputs` | filesystem-read, raw-block | `exec-self` |
| `blockdev` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `chgrp` | `root-optional` | `filesystem-writer` | `write-targets` | filesystem-read, filesystem-write | `exec-self` |
| `chown` | `root-optional` | `filesystem-writer` | `write-targets` | filesystem-read, filesystem-write | `exec-self` |
| `chroot` | `root-required` | `mount-admin` | `none-privileged-mount` | execute-children, namespace, process-control | `exec-self` |
| `chrt` | `root-optional` | `process-inspector` | `none-process-control` | execute-children, process-control | `exec-self` |
| `date` | `root-optional` | `filesystem-writer` | `read-only-inputs` | filesystem-read, process-control | `exec-self` |
| `dmesg` | `root-optional` | `process-inspector` | `read-only-inputs` | filesystem-read, kernel-log | `exec-self` |
| `fdisk` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `findfs` | `root-optional` | `block-inspector` | `read-only-inputs` | filesystem-read, raw-block | `exec-self` |
| `fsfreeze` | `root-required` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, mount, raw-block | `exec-self` |
| `fstrim` | `root-required` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, mount, raw-block | `exec-self` |
| `hostname` | `root-optional` | `mount-admin` | `none-privileged-mount` | process-control | `exec-self` |
| `install` | `root-optional` | `build-tool` | `none-exec-children` | execute-children, filesystem-read, filesystem-write | `exec-self` |
| `ionice` | `root-optional` | `process-inspector` | `none-process-control` | execute-children, process-control | `exec-self` |
| `kill` | `root-optional` | `process-inspector` | `none-process-control` | process-control | `exec-self` |
| `losetup` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `mknod` | `root-optional` | `filesystem-writer` | `write-targets` | filesystem-read, filesystem-write | `exec-self` |
| `mkswap` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `mount` | `root-required` | `mount-admin` | `none-privileged-mount` | filesystem-read, filesystem-write, mount | `exec-self` |
| `nice` | `root-optional` | `build-tool` | `none-exec-children` | execute-children, filesystem-read, filesystem-write | `exec-self` |
| `nsenter` | `root-optional` | `mount-admin` | `none-privileged-mount` | execute-children, mount, namespace, process-control | `exec-self` |
| `pivot_root` | `root-required` | `mount-admin` | `none-privileged-mount` | filesystem-read, filesystem-write, mount | `exec-self` |
| `prlimit` | `root-optional` | `process-inspector` | `none-process-control` | execute-children, process-control | `exec-self` |
| `setpriv` | `root-optional` | `mount-admin` | `none-privileged-mount` | execute-children, namespace, process-control | `exec-self` |
| `sfdisk` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `swapoff` | `root-required` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `swapon` | `root-required` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |
| `switch_root` | `root-required` | `mount-admin` | `none-privileged-mount` | execute-children, filesystem-read, filesystem-write, mount | `exec-self` |
| `taskset` | `root-optional` | `process-inspector` | `none-process-control` | execute-children, process-control | `exec-self` |
| `umount` | `root-required` | `mount-admin` | `none-privileged-mount` | filesystem-read, filesystem-write, mount | `exec-self` |
| `unshare` | `root-optional` | `mount-admin` | `none-privileged-mount` | execute-children, mount, namespace, process-control | `exec-self` |
| `util-linux-kill` | `root-optional` | `process-inspector` | `none-process-control` | process-control | `exec-self` |
| `wipefs` | `root-optional` | `block-mutator` | `none-raw-block` | filesystem-read, filesystem-write, raw-block | `exec-self` |

## Complete Applet Classification Table

| Applet | Canonical | Family | Maturity | Privilege | Execution | Syscall Profile | Landlock | Child Policy | Env Policy | Oracle |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `.` | `.` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `:` | `:` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `[` | `test` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `alias` | `alias` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `ar` | `ar` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `arch` | `uname` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `attr` | `attr` | `fam-acl-attr` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `attr 2.6.0` |
| `awk` | `awk` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `gawk 5.4.0` |
| `b2sum` | `b2sum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `base32` | `base32` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `base64` | `base64` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `basename` | `basename` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `basenc` | `basenc` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `bc` | `bc` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `no-child` | `sanitized` | `bc 1.08.2` |
| `bg` | `bg` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `bison` | `bison` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `bison 3.8.2` |
| `blkdiscard` | `blkdiscard` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `blkid` | `blkid` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `blockdev` | `blockdev` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `bomtool` | `bomtool` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `break` | `break` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `bunzip2` | `bzip2` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `bzip2 pinned` |
| `bzcat` | `bzip2` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `bzip2 pinned` |
| `bzip2` | `bzip2` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `bzip2 pinned` |
| `cat` | `cat` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cd` | `cd` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `chacl` | `chacl` | `fam-acl-attr` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `acl 2.4.0` |
| `chgrp` | `chgrp` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `chmod` | `chmod` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `chown` | `chown` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `chroot` | `chroot` | `fam-coreutils` | `releasable` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `coreutils 9.12` |
| `chrt` | `chrt` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `cksum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cmp` | `cmp` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `colon` | `:` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `column` | `column` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `comm` | `comm` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `command` | `command` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `continue` | `continue` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `cp` | `cp` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cpio` | `cpio` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `cpio pinned` |
| `csplit` | `csplit` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cut` | `cut` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `date` | `date` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `filesystem-writer` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dc` | `dc` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `no-child` | `sanitized` | `bc 1.08.2` |
| `dd` | `dd` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `df` | `df` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `diff` | `diff` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `diff3` | `diff3` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `dir` | `ls` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dircolors` | `dircolors` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dirname` | `dirname` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dmesg` | `dmesg` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `dot` | `.` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `du` | `du` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `echo` | `echo` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `egrep` | `grep` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `grep 3.12` |
| `env` | `env` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `eval` | `eval` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `exec` | `exec` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `exit` | `exit` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `expand` | `expand` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `export` | `export` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `expr` | `expr` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `factor` | `factor` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fallocate` | `fallocate` | `fam-storage` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `false` | `false` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fc` | `fc` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `fdisk` | `fdisk` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `fg` | `fg` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `fgrep` | `grep` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `grep 3.12` |
| `file` | `file` | `fam-file-magic` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `file 5.48` |
| `find` | `find` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `findutils 4.10.0` |
| `findfs` | `findfs` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `findmnt` | `findmnt` | `fam-storage` | `releasable` | `unprivileged-only` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `flex` | `flex` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `flex 2.6.4` |
| `flex++` | `flex` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `flex 2.6.4` |
| `flock` | `flock` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `util-linux 2.42.4` |
| `fmt` | `fmt` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fold` | `fold` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fsfreeze` | `fsfreeze` | `fam-storage` | `releasable` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `fstrim` | `fstrim` | `fam-storage` | `releasable` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `gawk` | `awk` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `gawk 5.4.0` |
| `gawkbug` | `gawkbug` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `gawk 5.4.0` |
| `getfacl` | `getfacl` | `fam-acl-attr` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `acl 2.4.0` |
| `getfattr` | `getfattr` | `fam-acl-attr` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `attr 2.6.0` |
| `getopt` | `getopt` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `getopts` | `getopts` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `grep` | `grep` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `grep 3.12` |
| `groups` | `groups` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `gunzip` | `gzip` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `gzexe` | `gzexe` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `fixed-child-list` | `sanitized` | `gzip 1.14` |
| `gzip` | `gzip` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `hash` | `hash` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `head` | `head` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `hexdump` | `hexdump` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `hostid` | `hostid` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `hostname` | `hostname` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `coreutils 9.12` |
| `id` | `id` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `install` | `install` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `coreutils 9.12` |
| `ionice` | `ionice` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `jobs` | `jobs` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `join` | `join` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `kill` | `kill` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `no-child` | `sanitized` | `coreutils 9.12` |
| `less` | `less` | `fam-pagers` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `less 710` |
| `lessecho` | `lessecho` | `fam-pagers` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `less 710` |
| `lex` | `flex` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `flex 2.6.4` |
| `link` | `link` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `ln` | `ln` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `locate` | `locate` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `findutils 4.10.0` |
| `logname` | `logname` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `losetup` | `losetup` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `ls` | `ls` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `lsblk` | `lsblk` | `fam-storage` | `releasable` | `unprivileged-only` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lscpu` | `lscpu` | `fam-namespaces-admin` | `releasable` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lsmem` | `lsmem` | `fam-namespaces-admin` | `releasable` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lsns` | `lsns` | `fam-namespaces-admin` | `releasable` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lz4` | `lz4` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `lz4c` | `lz4` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `lz4cat` | `lz4` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `lzcat` | `xz` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzcmp` | `xzdiff` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzdiff` | `xzdiff` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzegrep` | `xzgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzfgrep` | `xzgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzgrep` | `xzgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzless` | `xzless` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzma` | `xz` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzmadec` | `xzdec` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzmainfo` | `lzmainfo` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzmore` | `xzmore` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `m4` | `m4` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `m4 1.4.21` |
| `make` | `make` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `md5sum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mkdir` | `mkdir` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mkfifo` | `mkfifo` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mknod` | `mknod` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mkswap` | `mkswap` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mktemp` | `mktemp` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `more` | `more` | `fam-pagers` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mount` | `mount` | `fam-storage` | `releasable` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mountpoint` | `mountpoint` | `fam-storage` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mv` | `mv` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `nice` | `nice` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `nl` | `nl` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `nm` | `nm` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `nohup` | `nohup` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `nproc` | `nproc` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `nsenter` | `nsenter` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `numfmt` | `numfmt` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `od` | `od` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `paste` | `paste` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `patch` | `patch` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `patch 2.8` |
| `pathchk` | `pathchk` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `pccritic` | `pccritic` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `pinky` | `pinky` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `pivot_root` | `pivot_root` | `fam-namespaces-admin` | `releasable` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `pkg-config` | `pkgconf` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `pkgconf` | `pkgconf` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `pr` | `pr` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `printenv` | `printenv` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `inherit` | `coreutils 9.12` |
| `printf` | `printf` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `prlimit` | `prlimit` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `ptx` | `ptx` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `pwd` | `pwd` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `read` | `read` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `readelf` | `readelf` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `readlink` | `readlink` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `readonly` | `readonly` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `realpath` | `realpath` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `return` | `return` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `rev` | `rev` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `rm` | `rm` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `rmdir` | `rmdir` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `rmt` | `rmt` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `tar 1.35` |
| `sdiff` | `sdiff` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `sed` | `sed` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `sed 4.10` |
| `seq` | `seq` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `set` | `set` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `setfacl` | `setfacl` | `fam-acl-attr` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `acl 2.4.0` |
| `setfattr` | `setfattr` | `fam-acl-attr` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `attr 2.6.0` |
| `setpriv` | `setpriv` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `setsid` | `setsid` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `util-linux 2.42.4` |
| `sfdisk` | `sfdisk` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `sh` | `sh` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `sha1sum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha224sum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha256sum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha384sum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha512sum` | `cksum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `shift` | `shift` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `shred` | `shred` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `shuf` | `shuf` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sleep` | `sleep` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sort` | `sort` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `coreutils 9.12` |
| `spdxtool` | `spdxtool` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `split` | `split` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `coreutils 9.12` |
| `stat` | `stat` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `stdbuf` | `stdbuf` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `strings` | `strings` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `strip` | `strip` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `stty` | `stty` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sum` | `sum` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `swapoff` | `swapoff` | `fam-storage` | `releasable` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `swapon` | `swapon` | `fam-storage` | `releasable` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `switch_root` | `switch_root` | `fam-namespaces-admin` | `releasable` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `sync` | `sync` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tac` | `tac` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tail` | `tail` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tar` | `tar` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `fixed-child-list` | `sanitized` | `tar 1.35` |
| `taskset` | `taskset` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `tee` | `tee` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `test` | `test` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `timeout` | `timeout` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `times` | `times` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `touch` | `touch` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tr` | `tr` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `trap` | `trap` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `true` | `true` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `truncate` | `truncate` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tsort` | `tsort` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tty` | `tty` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `type` | `type` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `ulimit` | `ulimit` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `umask` | `umask` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `umount` | `umount` | `fam-storage` | `releasable` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `unalias` | `unalias` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `uname` | `uname` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `uncompress` | `gzip` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `unexpand` | `unexpand` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `uniq` | `uniq` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `unlink` | `unlink` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `unlz4` | `lz4` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `unlzma` | `xz` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `unset` | `unset` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `unshare` | `unshare` | `fam-namespaces-admin` | `releasable` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `unxz` | `xz` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `unzstd` | `zstd` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `updatedb` | `updatedb` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `findutils 4.10.0` |
| `uptime` | `uptime` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `users` | `users` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `util-linux-kill` | `kill` | `fam-coreutils` | `releasable` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `uuidgen` | `uuidgen` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `uuidparse` | `uuidparse` | `fam-sys-util` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `vdir` | `ls` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `wait` | `wait` | `fam-coreutils` | `releasable` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `wc` | `wc` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `who` | `who` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `whoami` | `whoami` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `wipefs` | `wipefs` | `fam-storage` | `releasable` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `xargs` | `xargs` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `findutils 4.10.0` |
| `xz` | `xz` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzcat` | `xz` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzcmp` | `xzdiff` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzdec` | `xzdec` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzdiff` | `xzdiff` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzegrep` | `xzgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzfgrep` | `xzgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzgrep` | `xzgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzless` | `xzless` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzmore` | `xzmore` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `yacc` | `bison` | `fam-kernel-build` | `releasable` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `bison 3.8.2` |
| `yes` | `yes` | `fam-coreutils` | `releasable` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `zcat` | `gzip` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zcmp` | `zdiff` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zdiff` | `zdiff` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zegrep` | `zgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zfgrep` | `zgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zforce` | `zforce` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `zgrep` | `zgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zless` | `zless` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zmore` | `zmore` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `znew` | `znew` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `zstd` | `zstd` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdcat` | `zstd` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdgrep` | `zstdgrep` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdless` | `zstdless` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdmt` | `zstd` | `fam-archives` | `releasable` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `zstd 1.5.7` |
