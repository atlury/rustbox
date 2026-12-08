# Rustbox Applet Security Policy (Generated)

> Generated deterministically from `specs/applet-security-manifest.json` by `scripts/gen_security_manifest.py`.
> Do not hand-edit this document.

## Summary

- **Policy version:** `phase-0-frozen`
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
| `pure-filter` | 46 |
| `filesystem-reader` | 118 |
| `filesystem-writer` | 34 |
| `build-tool` | 22 |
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
| `install` | `root-optional` | `filesystem-writer` | `write-targets` | filesystem-read, filesystem-write | `exec-self` |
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
| `.` | `.` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `:` | `:` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `[` | `test` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `alias` | `alias` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `ar` | `ar` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `arch` | `uname` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `attr` | `attr` | `fam-acl-attr` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `attr 2.6.0` |
| `awk` | `awk` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `gawk 5.4.0` |
| `b2sum` | `b2sum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `base32` | `base32` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `base64` | `base64` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `basename` | `basename` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `basenc` | `basenc` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `bc` | `bc` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `no-child` | `sanitized` | `bc 1.08.2` |
| `bg` | `bg` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `bison` | `bison` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `bison 3.8.2` |
| `blkdiscard` | `blkdiscard` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `blkid` | `blkid` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `blockdev` | `blockdev` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `bomtool` | `bomtool` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `break` | `break` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `bunzip2` | `bzip2` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `bzip2 pinned` |
| `bzcat` | `bzip2` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `bzip2 pinned` |
| `bzip2` | `bzip2` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `bzip2 pinned` |
| `cat` | `cat` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cd` | `cd` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `chacl` | `chacl` | `fam-acl-attr` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `acl 2.4.0` |
| `chgrp` | `chgrp` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `chmod` | `chmod` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `chown` | `chown` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `chroot` | `chroot` | `fam-coreutils` | `quarantined` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `coreutils 9.12` |
| `chrt` | `chrt` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `cksum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cmp` | `cmp` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `colon` | `:` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `column` | `column` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `comm` | `comm` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `command` | `command` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `continue` | `continue` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `cp` | `cp` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cpio` | `cpio` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `cpio pinned` |
| `csplit` | `csplit` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `cut` | `cut` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `date` | `date` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `filesystem-writer` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dc` | `dc` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `no-child` | `sanitized` | `bc 1.08.2` |
| `dd` | `dd` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `df` | `df` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `diff` | `diff` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `diff3` | `diff3` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `dir` | `ls` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dircolors` | `dircolors` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dirname` | `dirname` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `dmesg` | `dmesg` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `dot` | `.` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `du` | `du` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `echo` | `echo` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `egrep` | `grep` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `grep 3.12` |
| `env` | `env` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `eval` | `eval` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `exec` | `exec` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `exit` | `exit` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `expand` | `expand` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `export` | `export` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `expr` | `expr` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `factor` | `factor` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fallocate` | `fallocate` | `fam-storage` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `false` | `false` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fc` | `fc` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `fdisk` | `fdisk` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `fg` | `fg` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `fgrep` | `grep` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `grep 3.12` |
| `file` | `file` | `fam-file-magic` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `file 5.48` |
| `find` | `find` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `findutils 4.10.0` |
| `findfs` | `findfs` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `findmnt` | `findmnt` | `fam-storage` | `quarantined` | `unprivileged-only` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `flex` | `flex` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `flex 2.6.4` |
| `flex++` | `flex` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `flex 2.6.4` |
| `flock` | `flock` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `util-linux 2.42.4` |
| `fmt` | `fmt` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fold` | `fold` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `fsfreeze` | `fsfreeze` | `fam-storage` | `quarantined` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `fstrim` | `fstrim` | `fam-storage` | `quarantined` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `gawk` | `awk` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `gawk 5.4.0` |
| `gawkbug` | `gawkbug` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `gawk 5.4.0` |
| `getfacl` | `getfacl` | `fam-acl-attr` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `acl 2.4.0` |
| `getfattr` | `getfattr` | `fam-acl-attr` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `attr 2.6.0` |
| `getopt` | `getopt` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `getopts` | `getopts` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `grep` | `grep` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `grep 3.12` |
| `groups` | `groups` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `gunzip` | `gzip` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `gzexe` | `gzexe` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `fixed-child-list` | `sanitized` | `gzip 1.14` |
| `gzip` | `gzip` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `hash` | `hash` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `head` | `head` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `hexdump` | `hexdump` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `hostid` | `hostid` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `hostname` | `hostname` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `coreutils 9.12` |
| `id` | `id` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `install` | `install` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `ionice` | `ionice` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `jobs` | `jobs` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `join` | `join` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `kill` | `kill` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `no-child` | `sanitized` | `coreutils 9.12` |
| `less` | `less` | `fam-pagers` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `less 710` |
| `lessecho` | `lessecho` | `fam-pagers` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `less 710` |
| `lex` | `flex` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `flex 2.6.4` |
| `link` | `link` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `ln` | `ln` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `locate` | `locate` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `findutils 4.10.0` |
| `logname` | `logname` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `losetup` | `losetup` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `ls` | `ls` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `lsblk` | `lsblk` | `fam-storage` | `quarantined` | `unprivileged-only` | `exec-self` | `block-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lscpu` | `lscpu` | `fam-namespaces-admin` | `quarantined` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lsmem` | `lsmem` | `fam-namespaces-admin` | `quarantined` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lsns` | `lsns` | `fam-namespaces-admin` | `quarantined` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `lz4` | `lz4` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `lz4c` | `lz4` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `lz4cat` | `lz4` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `lzcat` | `xz` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzcmp` | `xzdiff` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzdiff` | `xzdiff` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzegrep` | `xzgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzfgrep` | `xzgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzgrep` | `xzgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzless` | `xzless` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzma` | `xz` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzmadec` | `xzdec` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzmainfo` | `lzmainfo` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `lzmore` | `xzmore` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `m4` | `m4` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `sanitized` | `m4 1.4.21` |
| `make` | `make` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `md5sum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mkdir` | `mkdir` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mkfifo` | `mkfifo` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mknod` | `mknod` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `mkswap` | `mkswap` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mktemp` | `mktemp` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `more` | `more` | `fam-pagers` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mount` | `mount` | `fam-storage` | `quarantined` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mountpoint` | `mountpoint` | `fam-storage` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `mv` | `mv` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `nice` | `nice` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `nl` | `nl` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `nm` | `nm` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `nohup` | `nohup` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `nproc` | `nproc` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `nsenter` | `nsenter` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `numfmt` | `numfmt` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `od` | `od` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `paste` | `paste` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `patch` | `patch` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `patch 2.8` |
| `pathchk` | `pathchk` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `pccritic` | `pccritic` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `pinky` | `pinky` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `pivot_root` | `pivot_root` | `fam-namespaces-admin` | `quarantined` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `pkg-config` | `pkgconf` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `pkgconf` | `pkgconf` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `pr` | `pr` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `printenv` | `printenv` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `inherit` | `coreutils 9.12` |
| `printf` | `printf` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `prlimit` | `prlimit` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `ptx` | `ptx` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `pwd` | `pwd` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `read` | `read` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `readelf` | `readelf` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `readlink` | `readlink` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `readonly` | `readonly` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `realpath` | `realpath` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `return` | `return` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `rev` | `rev` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `rm` | `rm` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `rmdir` | `rmdir` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `rmt` | `rmt` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `tar 1.35` |
| `sdiff` | `sdiff` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `diffutils 3.12` |
| `sed` | `sed` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `sed 4.10` |
| `seq` | `seq` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `set` | `set` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `setfacl` | `setfacl` | `fam-acl-attr` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `acl 2.4.0` |
| `setfattr` | `setfattr` | `fam-acl-attr` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `attr 2.6.0` |
| `setpriv` | `setpriv` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `setsid` | `setsid` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `util-linux 2.42.4` |
| `sfdisk` | `sfdisk` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `sh` | `sh` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `sha1sum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha224sum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha256sum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha384sum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sha512sum` | `cksum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `shift` | `shift` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `shred` | `shred` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `shuf` | `shuf` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sleep` | `sleep` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sort` | `sort` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `spdxtool` | `spdxtool` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `pkgconf 3.0.11` |
| `split` | `split` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `stat` | `stat` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `stdbuf` | `stdbuf` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `strings` | `strings` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `strip` | `strip` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `posix-2024 IEEE-1003.1-2024` |
| `stty` | `stty` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `process-inspector` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `sum` | `sum` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `swapoff` | `swapoff` | `fam-storage` | `quarantined` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `swapon` | `swapon` | `fam-storage` | `quarantined` | `root-required` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `switch_root` | `switch_root` | `fam-namespaces-admin` | `quarantined` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `sync` | `sync` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tac` | `tac` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tail` | `tail` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tar` | `tar` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `fixed-child-list` | `sanitized` | `tar 1.35` |
| `taskset` | `taskset` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `tee` | `tee` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `test` | `test` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `timeout` | `timeout` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `coreutils 9.12` |
| `times` | `times` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `touch` | `touch` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tr` | `tr` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `trap` | `trap` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `true` | `true` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-safe` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `truncate` | `truncate` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tsort` | `tsort` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `tty` | `tty` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `type` | `type` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `ulimit` | `ulimit` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `umask` | `umask` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `umount` | `umount` | `fam-storage` | `quarantined` | `root-required` | `exec-self` | `mount-admin` | `none-privileged-mount` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `unalias` | `unalias` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `uname` | `uname` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `uncompress` | `gzip` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `unexpand` | `unexpand` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `uniq` | `uniq` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `unlink` | `unlink` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `coreutils 9.12` |
| `unlz4` | `lz4` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `lz4 1.11.1` |
| `unlzma` | `xz` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `unset` | `unset` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `unshare` | `unshare` | `fam-namespaces-admin` | `quarantined` | `root-optional` | `exec-self` | `mount-admin` | `none-privileged-mount` | `unrestricted-reviewed` | `sanitized` | `util-linux 2.42.4` |
| `unxz` | `xz` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `unzstd` | `zstd` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `updatedb` | `updatedb` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-writer` | `write-targets` | `no-child` | `sanitized` | `findutils 4.10.0` |
| `uptime` | `uptime` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `users` | `users` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `util-linux-kill` | `kill` | `fam-coreutils` | `quarantined` | `root-optional` | `exec-self` | `process-inspector` | `none-process-control` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `uuidgen` | `uuidgen` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `uuidparse` | `uuidparse` | `fam-sys-util` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `vdir` | `ls` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `wait` | `wait` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `in-process-required` | `pure-filter` | `none-pure` | `no-child` | `inherit` | `posix-2024 IEEE-1003.1-2024` |
| `wc` | `wc` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `who` | `who` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `whoami` | `whoami` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `coreutils 9.12` |
| `wipefs` | `wipefs` | `fam-storage` | `quarantined` | `root-optional` | `exec-self` | `block-mutator` | `none-raw-block` | `no-child` | `sanitized` | `util-linux 2.42.4` |
| `xargs` | `xargs` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `unrestricted-reviewed` | `inherit` | `findutils 4.10.0` |
| `xz` | `xz` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzcat` | `xz` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzcmp` | `xzdiff` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzdec` | `xzdec` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzdiff` | `xzdiff` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzegrep` | `xzgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzfgrep` | `xzgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzgrep` | `xzgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzless` | `xzless` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `xzmore` | `xzmore` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `xz 5.8.4` |
| `yacc` | `bison` | `fam-kernel-build` | `quarantined` | `unprivileged-only` | `exec-self` | `build-tool` | `none-exec-children` | `fixed-child-list` | `sanitized` | `bison 3.8.2` |
| `yes` | `yes` | `fam-coreutils` | `quarantined` | `unprivileged-only` | `exec-self` | `pure-filter` | `none-pure` | `no-child` | `sanitized` | `coreutils 9.12` |
| `zcat` | `gzip` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zcmp` | `zdiff` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zdiff` | `zdiff` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zegrep` | `zgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zfgrep` | `zgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zforce` | `zforce` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `zgrep` | `zgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zless` | `zless` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `zmore` | `zmore` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `gzip 1.14` |
| `znew` | `znew` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `gzip 1.14` |
| `zstd` | `zstd` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdcat` | `zstd` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdgrep` | `zstdgrep` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdless` | `zstdless` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `filesystem-reader` | `read-only-inputs` | `no-child` | `sanitized` | `zstd 1.5.7` |
| `zstdmt` | `zstd` | `fam-archives` | `quarantined` | `unprivileged-only` | `exec-self` | `archive-tool` | `archive-extract` | `no-child` | `sanitized` | `zstd 1.5.7` |
