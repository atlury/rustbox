#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Source-of-truth security manifest generator, validator, and doc emitter for Rustbox.

Implements Sections 6-7 & Phase 0/1 of rustbox-security-plan.txt:
  * Generates and validates specs/applet-security-manifest.json
  * Enforces all 8 mandatory manifest rejection invariants (S-01..S-03, S-17)
  * Generates auditable docs/security-policy.md
"""

from __future__ import annotations

import argparse
import copy
import json
import re
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"
APPLETS_SRC = ROOT / "crates" / "rustbox-applets" / "src"
TOP_LIB = ROOT / "src" / "lib.rs"
RELEASES_PATH = ROOT / "upstream" / "releases.json"
MANIFEST_PATH = ROOT / "specs" / "applet-security-manifest.json"
POLICY_DOC_PATH = ROOT / "docs" / "security-policy.md"
GEN_APPLETS_RS = ROOT / "crates" / "rustbox-applets" / "src" / "generated_registry.rs"
GEN_TOP_RS = ROOT / "src" / "generated_applets.rs"

VALID_PROFILES = ("kernel-builder", "modern-storage", "rustbox-target", "audit-all")
VALID_MATURITY = ("experimental", "quarantined", "verified", "releasable")
VALID_PRIVILEGE_STRS = ("unprivileged-only", "root-required", "root-optional")
VALID_EFFECTS = {
    "none",
    "filesystem-read",
    "filesystem-write",
    "network-client",
    "raw-block",
    "mount",
    "process-control",
    "execute-children",
    "tty",
    "kernel-log",
    "namespace",
}
VALID_EXECUTION = ("in-process-required", "in-process-safe", "exec-self")
VALID_SYSCALL_PROFILES = (
    "pure-filter",
    "filesystem-reader",
    "filesystem-writer",
    "build-tool",
    "archive-tool",
    "process-inspector",
    "block-inspector",
    "block-mutator",
    "mount-admin",
    "network-client",
)
VALID_CHILD_POLICIES = ("no-child", "fixed-child-list", "unrestricted-reviewed")
VALID_ENV_POLICIES = ("inherit", "sanitized", "exact-allowlist", "empty")

# Shared helper / data modules that do not expose applets directly; each declares its owning families.
SHARED_HELPER_MODULES: dict[str, list[str]] = {
    "common": ["fam-coreutils", "fam-pagers", "fam-archives", "fam-kernel-build", "fam-file-magic", "fam-storage", "fam-acl-attr", "fam-sys-util", "fam-namespaces-admin"],
    "chown_common": ["fam-coreutils"],
    "copy_common": ["fam-coreutils"],
    "bison_diag": ["fam-kernel-build"],
    "storage_help": ["fam-storage"],
    "wave27_catalog": ["fam-kernel-build"],
    "wave32_catalog": ["fam-kernel-build"],
    "wave32_data": ["fam-kernel-build"],
}

# Family -> profile membership & Cargo feature mapping.
FAMILIES: dict[str, dict[str, Any]] = {
    "fam-coreutils": {
        "description": "GNU Coreutils, POSIX sh/builtins, grep, sed, diffutils, ul_getopt, ul_kill",
        "profiles": ["kernel-builder", "modern-storage", "rustbox-target", "audit-all"],
        "depends_on": [],
    },
    "fam-pagers": {
        "description": "Terminal pagers (less, more) shared by compressed z*/xz* helpers",
        "profiles": ["kernel-builder", "modern-storage", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
    "fam-sys-util": {
        "description": "General system utilities (flock, hexdump, column, rev, setsid, uuidgen, uuidparse)",
        "profiles": ["kernel-builder", "modern-storage", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
    "fam-archives": {
        "description": "Archive and compression toolchain (tar, cpio, gzip, bzip2, xz, lz4, zstd)",
        "profiles": ["kernel-builder", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils", "fam-pagers"],
    },
    "fam-kernel-build": {
        "description": "Linux kernel build toolchain (gawk, bc, m4, flex, bison, findutils, patch, bintools, readelf, pkgconf, curl, wget)",
        "profiles": ["kernel-builder", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
    "fam-file-magic": {
        "description": "file(1) and embedded 460 KiB file_magic.mgc.zlib database",
        "profiles": ["kernel-builder", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
    "fam-storage": {
        "description": "Modern block, partition, swap, and mount administration tools",
        "profiles": ["modern-storage", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
    "fam-acl-attr": {
        "description": "POSIX ACL and extended attribute tools (getfacl, setfacl, chacl, attr, getfattr, setfattr)",
        "profiles": ["modern-storage", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
    "fam-namespaces-admin": {
        "description": "Namespaces, privilege dropping, root switching, kernel log, and scheduling tools",
        "profiles": ["modern-storage", "rustbox-target", "audit-all"],
        "depends_on": ["fam-coreutils"],
    },
}

MODULE_TO_FAMILY: dict[str, str] = {
    # fam-pagers
    "less": "fam-pagers",
    # fam-sys-util
    "flock": "fam-sys-util",
    "hexdump": "fam-sys-util",
    "column": "fam-sys-util",
    "rev": "fam-sys-util",
    "setsid": "fam-sys-util",
    "uuidgen": "fam-sys-util",
    "uuidparse": "fam-sys-util",
    # fam-archives
    "tar": "fam-archives",
    "cpio": "fam-archives",
    "gzip_cmd": "fam-archives",
    "bzip2_cmd": "fam-archives",
    "xz_cmd": "fam-archives",
    "lz4_cmd": "fam-archives",
    "zstd_cmd": "fam-archives",
    # fam-kernel-build
    "bc_dc": "fam-kernel-build",
    "bison_cmd": "fam-kernel-build",
    "flex_cmd": "fam-kernel-build",
    "m4": "fam-kernel-build",
    "gawk": "fam-kernel-build",
    "findutils": "fam-kernel-build",
    "patch": "fam-kernel-build",
    "posix_bintools": "fam-kernel-build",
    "readelf": "fam-kernel-build",
    "pkgconf": "fam-kernel-build",
    "net_fetch": "fam-kernel-build",
    # fam-file-magic
    "file_cmd": "fam-file-magic",
    # fam-storage
    "mount": "fam-storage",
    "umount": "fam-storage",
    "mountpoint": "fam-storage",
    "findmnt": "fam-storage",
    "findfs": "fam-storage",
    "blkid": "fam-storage",
    "lsblk": "fam-storage",
    "losetup": "fam-storage",
    "wipefs": "fam-storage",
    "fstrim": "fam-storage",
    "fsfreeze": "fam-storage",
    "fdisk": "fam-storage",
    "sfdisk": "fam-storage",
    "mkswap": "fam-storage",
    "swapon": "fam-storage",
    "swapoff": "fam-storage",
    "blockdev": "fam-storage",
    "blkdiscard": "fam-storage",
    "fallocate": "fam-storage",
    # fam-acl-attr
    "acl_tools": "fam-acl-attr",
    "attr_tools": "fam-acl-attr",
    # fam-namespaces-admin
    "dmesg": "fam-namespaces-admin",
    "setpriv": "fam-namespaces-admin",
    "chrt": "fam-namespaces-admin",
    "ionice": "fam-namespaces-admin",
    "prlimit": "fam-namespaces-admin",
    "taskset": "fam-namespaces-admin",
    "lscpu": "fam-namespaces-admin",
    "lsmem": "fam-namespaces-admin",
    "lsns": "fam-namespaces-admin",
    "nsenter": "fam-namespaces-admin",
    "unshare": "fam-namespaces-admin",
    "pivot_root": "fam-namespaces-admin",
    "switch_root": "fam-namespaces-admin",
}

# Canonical name mapping for aliases (alias -> canonical applet name)
ALIAS_TO_CANONICAL: dict[str, str] = {
    "[": "test",
    "arch": "uname",
    "bunzip2": "bzip2",
    "bzcat": "bzip2",
    "colon": ":",
    "dot": ".",
    "egrep": "grep",
    "fgrep": "grep",
    "flex++": "flex",
    "gawk": "awk",
    "gunzip": "gzip",
    "lex": "flex",
    "lz4c": "lz4",
    "lz4cat": "lz4",
    "lzcat": "xz",
    "lzma": "xz",
    "lzmadec": "xzdec",
    "md5sum": "cksum",
    "pkg-config": "pkgconf",
    "ranlib": "ar",
    "sha1sum": "cksum",
    "sha224sum": "cksum",
    "sha256sum": "cksum",
    "sha384sum": "cksum",
    "sha512sum": "cksum",
    "uncompress": "gzip",
    "unlz4": "lz4",
    "unlzma": "xz",
    "unxz": "xz",
    "unzstd": "zstd",
    "xzcat": "xz",
    "yacc": "bison",
    "zcat": "gzip",
    "zstdcat": "zstd",
    "zstdmt": "zstd",
}

# Dispatch-level non-listed aliases (handled in dispatch() before binary search)
DISPATCH_ALIASES: dict[str, str] = {
    "ginstall": "install",
}

# Shell builtins that MUST run in-process for POSIX shell state semantics
IN_PROCESS_REQUIRED_BUILTINS = {
    ".", ":", "alias", "bg", "break", "cd", "colon", "command", "continue",
    "dot", "eval", "exec", "exit", "export", "fc", "fg", "getopts", "hash",
    "jobs", "read", "readonly", "return", "set", "shift", "times", "trap",
    "type", "ulimit", "umask", "unalias", "unset", "wait",
}

# Pure intrinsics safe to run in-process when invoked from sh
IN_PROCESS_SAFE_INTRINSICS = {
    "[", "echo", "false", "printf", "pwd", "test", "true",
}

# Pure filter applets (stdin/stdout/memory/time/exit only; no arbitrary FS stat/open/write/exec)
PURE_FILTER_APPLETS = {
    "basename", "dirname", "echo", "expr", "factor", "false", "getopt",
    "numfmt", "printf", "seq", "sleep", "true", "uuidparse", "yes",
}

# Read-only filesystem readers / inspectors
FS_READER_APPLETS = {
    "[", "b2sum", "base32", "base64", "basenc", "bzcat", "cat", "cksum", "cmp", "column",
    "comm", "cut", "df", "diff", "diff3", "dir", "dircolors", "du", "egrep",
    "expand", "fgrep", "file", "fmt", "fold", "getfacl", "getfattr", "grep",
    "groups", "head", "hexdump", "hostid", "id", "join", "less", "lessecho",
    "locate", "logname", "ls", "lz4cat", "lzcat", "lzcmp", "lzdiff", "lzegrep",
    "lzfgrep", "lzgrep", "lzless", "lzmadec", "lzmainfo", "lzmore", "md5sum",
    "more", "mountpoint", "nl", "nm", "nproc", "od", "paste", "pathchk", "pinky", "pr",
    "printenv", "ptx", "pwd", "readelf", "readlink", "realpath", "rev",
    "sdiff", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum",
    "shuf", "stat", "strings", "sum", "tail", "test", "tr", "tsort", "tty",
    "uname", "arch", "unexpand", "uniq", "uptime", "users", "uuidgen", "vdir", "wc",
    "who", "whoami", "xzcat", "xzcmp", "xzdec", "xzdiff", "xzegrep", "xzfgrep",
    "xzgrep", "xzless", "xzmore", "zcat", "zcmp", "zdiff", "zegrep", "zfgrep",
    "zgrep", "zless", "zmore", "zstdcat", "zstdgrep", "zstdless", "bomtool",
    "pccritic", "pkg-config", "pkgconf", "spdxtool",
}

# Filesystem writers (ordinary non-root / optional-root path mutators)
FS_WRITER_APPLETS = {
    "attr", "bison", "chacl", "chgrp", "chmod", "chown", "cp", "csplit", "dd",
    "fallocate", "flex", "flex++", "lex", "link", "ln", "mkdir", "mkfifo", "mknod", "mktemp",
    "mv", "patch", "rm", "rmdir", "setfacl", "setfattr", "shred", "sort",
    "split", "strip", "sync", "tac", "tee", "touch", "truncate", "unlink",
    "updatedb", "yacc",
}

# Archive and compression writers/extractors
ARCHIVE_APPLETS = {
    "ar", "bunzip2", "bzip2", "cpio", "gunzip", "gzexe", "gzip",
    "lz4", "lz4c", "lzma", "ranlib", "rmt", "tar", "uncompress", "unlz4", "unlzma",
    "unxz", "unzstd", "xz", "zforce", "znew", "zstd", "zstdmt",
}

# Build tools / interpreters / child-spawners
BUILD_OR_EXEC_APPLETS = {
    "awk", "env", "find", "flock",
    "gawk", "gawkbug", "install", "m4", "make", "nice", "nohup",
    "sed", "setsid", "sh", "stdbuf", "timeout", "xargs",
}

# Process / system inspectors & control
PROCESS_INSPECTOR_APPLETS = {
    "lscpu", "lsmem", "lsns", "stty", "dmesg",
}
PROCESS_CONTROL_APPLETS = {
    "chrt", "ionice", "kill", "prlimit", "taskset", "util-linux-kill",
}

# Block / storage inspectors & mutators
BLOCK_INSPECTOR_APPLETS = {
    "blkid", "findfs", "findmnt", "lsblk",
}
BLOCK_MUTATOR_APPLETS = {
    "blkdiscard", "blockdev", "fdisk", "fsfreeze", "fstrim", "losetup",
    "mkswap", "sfdisk", "swapoff", "swapon", "wipefs",
}

# Mount / namespace / root administration
MOUNT_ADMIN_APPLETS = {
    "chroot", "hostname", "mount", "nsenter", "pivot_root", "setpriv",
    "switch_root", "umount", "unshare",
}

# Miniature HTTPS/HTTP network fetch clients
NETWORK_CLIENT_APPLETS = {
    "curl", "wget",
}

# Applets with privileged operations (root-required or root-optional)
PRIVILEGE_MAP: dict[str, Any] = {
    # Root-required system/kernel operations
    "chroot": "root-required",
    "fsfreeze": "root-required",
    "fstrim": "root-required",
    "mount": "root-required",
    "pivot_root": "root-required",
    "swapoff": "root-required",
    "swapon": "root-required",
    "switch_root": "root-required",
    "umount": "root-required",
    # Root-optional (works unprivileged on user files/images/userns, or elevated on host devices)
    "blkdiscard": "root-optional",
    "blkid": "root-optional",
    "blockdev": "root-optional",
    "chgrp": "root-optional",
    "chown": "root-optional",
    "chrt": "root-optional",
    "date": "root-optional",
    "dmesg": "root-optional",
    "fdisk": "root-optional",
    "findfs": "root-optional",
    "hostname": "root-optional",
    "install": "root-optional",
    "ionice": "root-optional",
    "kill": "root-optional",
    "losetup": "root-optional",
    "mknod": "root-optional",
    "mkswap": "root-optional",
    "nice": "root-optional",
    "nsenter": "root-optional",
    "prlimit": "root-optional",
    "setpriv": "root-optional",
    "sfdisk": "root-optional",
    "taskset": "root-optional",
    "unshare": "root-optional",
    "util-linux-kill": "root-optional",
    "wipefs": "root-optional",
}

# Effects required to justify root-required / root-optional / capabilities
PRIVILEGED_EFFECTS = {
    "raw-block",
    "mount",
    "process-control",
    "namespace",
    "kernel-log",
    "filesystem-write",
}


def parse_native_applets() -> list[tuple[str, str, str]]:
    src = GEN_APPLETS_RS if GEN_APPLETS_RS.is_file() else APPLETS_LIB
    text = src.read_text(encoding="utf-8")
    return re.findall(
        r'NativeApplet\s*\{\s*name:\s*"([^"]+)"\s*,\s*run:\s*([a-zA-Z0-9_]+)::([a-zA-Z0-9_]+)\s*,',
        text,
    )


def parse_top_applets() -> list[str]:
    src = GEN_TOP_RS if GEN_TOP_RS.is_file() else TOP_LIB
    text = src.read_text(encoding="utf-8")
    return re.findall(r'native_applet!\("([^"]+)"\)', text)


def load_releases() -> dict[str, dict[str, Any]]:
    data = json.loads(RELEASES_PATH.read_text(encoding="utf-8"))
    return data.get("releases", {})


def resolve_oracle(name: str, mod: str, releases: dict[str, dict[str, Any]]) -> dict[str, str]:
    def rel(pkg: str, util: str | None = None) -> dict[str, str]:
        ver = releases.get(pkg, {}).get("version", "pinned")
        return {"package": pkg, "version": ver, "utility": util or name}

    if mod == "acl_tools":
        return rel("acl")
    if mod == "attr_tools":
        return rel("attr")
    if mod == "bc_dc":
        return rel("bc")
    if mod == "bison_cmd":
        return rel("bison")
    if mod == "bzip2_cmd":
        return rel("bzip2")
    if mod == "cpio":
        return rel("cpio")
    if mod == "diffutils":
        return rel("diffutils")
    if mod == "file_cmd":
        return rel("file")
    if mod == "findutils":
        return rel("findutils")
    if mod == "flex_cmd":
        return rel("flex")
    if mod == "gawk":
        return rel("gawk")
    if mod == "grep":
        return rel("grep")
    if mod == "gzip_cmd":
        return rel("gzip")
    if mod == "less":
        return rel("less")
    if mod == "lz4_cmd":
        return rel("lz4")
    if mod == "m4":
        return rel("m4")
    if mod == "patch":
        return rel("patch")
    if mod == "pkgconf":
        return rel("pkgconf")
    if mod == "sed":
        return rel("sed")
    if mod == "tar":
        return rel("tar")
    if mod == "xz_cmd":
        return rel("xz")
    if mod == "zstd_cmd":
        return rel("zstd")
    if mod == "net_fetch":
        return {"package": "rfc9110-tls13", "version": "RFC-9110-8446", "utility": name}
    if mod in {"posix_bintools", "readelf"}:
        return {"package": "posix-2024", "version": "IEEE-1003.1-2024", "utility": name}
    if mod in {
        "blkdiscard", "blkid", "blockdev", "chrt", "column", "dmesg", "fallocate",
        "fdisk", "findfs", "findmnt", "flock", "fsfreeze", "fstrim", "hexdump",
        "ionice", "losetup", "lsblk", "lscpu", "lsmem", "lsns", "mkswap", "more",
        "mount", "mountpoint", "nsenter", "pivot_root", "prlimit", "rev",
        "setpriv", "setsid", "sfdisk", "swapoff", "swapon", "switch_root",
        "taskset", "ul_getopt", "ul_kill", "umount", "unshare", "uuidgen",
        "uuidparse", "wipefs",
    }:
        return rel("util-linux", "kill" if name == "util-linux-kill" else name)
    return rel("coreutils")


def build_applet_record(
    name: str,
    mod: str,
    fn_name: str,
    releases: dict[str, dict[str, Any]],
    default_maturity: str = "quarantined",
) -> dict[str, Any]:
    family = MODULE_TO_FAMILY.get(mod, "fam-coreutils")
    profiles = list(FAMILIES[family]["profiles"])
    canonical = ALIAS_TO_CANONICAL.get(name, name)
    privilege = PRIVILEGE_MAP.get(name, "unprivileged-only")

    # Execution policy (Phase 3 classification)
    if name in IN_PROCESS_REQUIRED_BUILTINS:
        execution = "in-process-required"
    elif name in IN_PROCESS_SAFE_INTRINSICS:
        execution = "in-process-safe"
    else:
        execution = "exec-self"

    # Syscall profile, effects, landlock, child policy, env policy, fd policy, input limits
    if name in IN_PROCESS_REQUIRED_BUILTINS:
        can_exec = name in {"command", "eval", "exec"}
        syscall_profile = "build-tool" if can_exec else "pure-filter"
        effects = ["execute-children"] if can_exec else ["none"]
        landlock_profile = "none-exec-children" if can_exec else "none-pure"
        landlock_rationale = (
            "POSIX shell exec/eval/command builtin can execute arbitrary user commands"
            if can_exec
            else "POSIX shell builtin; no direct filesystem writes outside shell redirections"
        )
        child_policy = "unrestricted-reviewed" if can_exec else "no-child"
        env_policy = "inherit"
        close_extra = False
        limits = {"max_item_bytes": 16 * 1024 * 1024, "max_nesting": 256, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["cargo:posix_shell", "posix:sh-posix-expansions-pipelines-heredoc-trap"]
    elif name in MOUNT_ADMIN_APPLETS:
        syscall_profile = "mount-admin"
        if name in {"mount", "umount", "pivot_root", "switch_root"}:
            effects = ["mount", "filesystem-read", "filesystem-write"]
            if name == "switch_root":
                effects.append("execute-children")
            child_policy = "unrestricted-reviewed" if name == "switch_root" else "no-child"
        elif name in {"unshare", "nsenter", "chroot", "setpriv"}:
            effects = ["namespace", "process-control", "execute-children"]
            if name in {"unshare", "nsenter"}:
                effects.append("mount")
            child_policy = "unrestricted-reviewed"
        else:  # hostname
            effects = ["process-control"]
            child_policy = "no-child"
        landlock_profile = "none-privileged-mount"
        landlock_rationale = "Linux Landlock cannot express mount/namespace/chroot/credential syscalls; enforced via seccomp mount-admin + safe_fs + credential gate"
        env_policy = "sanitized"
        close_extra = name in {"mount", "umount", "pivot_root", "hostname"}
        limits = {"max_item_bytes": 4 * 1024 * 1024, "max_nesting": 64, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["vm:privileged-suite", "audit:security-regressions", "cfindings:F04"]
    elif name in BLOCK_MUTATOR_APPLETS:
        syscall_profile = "block-mutator"
        effects = ["raw-block", "filesystem-read", "filesystem-write"]
        if name in {"fsfreeze", "fstrim"}:
            effects.append("mount")
        landlock_profile = "none-raw-block"
        landlock_rationale = "Block-device ioctls and explicit user-named device paths are guarded by verified fstat identity, exclusive flock, and seccomp block-mutator"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = True
        limits = {"max_item_bytes": 64 * 1024 * 1024, "max_nesting": 64, "max_entries": 4096, "max_expansion_ratio": 1}
        tests = ["vm:privileged-suite", "audit:security-regressions", f"cargo:{mod}"]
    elif name in BLOCK_INSPECTOR_APPLETS:
        syscall_profile = "block-inspector"
        effects = ["raw-block", "filesystem-read"]
        landlock_profile = "read-only-inputs"
        landlock_rationale = "Read-only block/sysfs/procfs inspection"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = True
        limits = {"max_item_bytes": 64 * 1024 * 1024, "max_nesting": 64, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["vm:privileged-suite", "cargo:blkid", "fuzz:fuzz_partition_tables_and_superblocks_fdisk_sfdisk_blkid"]
    elif name in PROCESS_CONTROL_APPLETS:
        syscall_profile = "process-inspector"
        effects = ["process-control"]
        if name in {"chrt", "ionice", "prlimit", "taskset"}:
            effects.append("execute-children")
            child_policy = "unrestricted-reviewed"
        else:
            child_policy = "no-child"
        landlock_profile = "none-process-control"
        landlock_rationale = "Operates on PIDs/signals/sched/rlimits rather than filesystem trees"
        env_policy = "sanitized"
        close_extra = name in {"kill", "util-linux-kill"}
        limits = {"max_item_bytes": 1024 * 1024, "max_nesting": 32, "max_entries": 4096, "max_expansion_ratio": 1}
        tests = ["vm:privileged-suite", "cargo:rustbox-core"]
    elif name in PROCESS_INSPECTOR_APPLETS:
        syscall_profile = "process-inspector"
        effects = ["filesystem-read"]
        if name == "dmesg":
            effects.append("kernel-log")
        if name == "stty":
            effects.append("tty")
        landlock_profile = "read-only-inputs"
        landlock_rationale = "Read-only procfs/sysfs/klog/tty inspection"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = name != "stty"
        limits = {"max_item_bytes": 16 * 1024 * 1024, "max_nesting": 32, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["vm:privileged-suite", "cargo:stty"]
    elif name in ARCHIVE_APPLETS:
        syscall_profile = "archive-tool"
        effects = ["filesystem-read", "filesystem-write"]
        child_policy = "no-child"
        landlock_profile = "archive-extract"
        landlock_rationale = "Bounded extraction root + safe_fs symlink escape protection + seccomp archive-tool"
        env_policy = "sanitized"
        close_extra = True
        limits = {
            "max_item_bytes": 256 * 1024 * 1024,
            "max_nesting": 256,
            "max_entries": 1_000_000,
            "max_expansion_ratio": 1000,
        }
        tests = ["cargo:tar", "cargo:cpio", "cargo:xz_cmd", "cargo:zstd_cmd", "audit:security-regressions", "cfindings:F12"]
    elif name in BUILD_OR_EXEC_APPLETS:
        syscall_profile = "build-tool"
        effects = ["filesystem-read", "filesystem-write", "execute-children"]
        if name in {"flex", "flex++", "lex", "bison", "yacc", "install", "sed"}:
            child_policy = "fixed-child-list"
        else:
            child_policy = "unrestricted-reviewed"
        landlock_profile = "none-exec-children"
        landlock_rationale = "Build/exec wrappers spawn arbitrary user build commands across source/build trees; enforced via fresh-process isolation and seccomp build-tool"
        env_policy = "inherit" if name in {"sh", "env", "make", "xargs", "find", "timeout", "nice", "nohup", "setsid", "flock", "stdbuf"} else "sanitized"
        close_extra = False
        limits = {"max_item_bytes": 128 * 1024 * 1024, "max_nesting": 512, "max_entries": 1_000_000, "max_expansion_ratio": 100}
        tests = ["posix:conformance", "cargo:rustbox-applets"]
    elif name in FS_WRITER_APPLETS:
        syscall_profile = "filesystem-writer"
        effects = ["filesystem-read", "filesystem-write"]
        landlock_profile = "write-targets"
        landlock_rationale = "Controlled file creation/modification/rename; no network, mount, or child exec"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = True
        limits = {"max_item_bytes": 256 * 1024 * 1024, "max_nesting": 256, "max_entries": 1_000_000, "max_expansion_ratio": 1}
        tests = ["cfindings:regressions", "audit:security-regressions", "cargo:rustbox-applets"]
    elif name in NETWORK_CLIENT_APPLETS:
        syscall_profile = "network-client"
        effects = ["filesystem-read", "filesystem-write", "network-client"]
        landlock_profile = "write-targets"
        landlock_rationale = "Controlled HTTP/HTTPS download materialization via safe_fs O_NOFOLLOW; seccomp network-client restricts sockets to AF_INET/AF_INET6 STREAM/DGRAM and blocks exec/listen/accept/mount"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = True
        limits = {"max_item_bytes": 256 * 1024 * 1024, "max_nesting": 64, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["cargo:net_fetch", "cargo:http_client", "cargo:tls13"]
    elif name == "date":
        syscall_profile = "filesystem-writer"
        effects = ["filesystem-read", "process-control"]
        landlock_profile = "read-only-inputs"
        landlock_rationale = "Reads timezone/input files; optional clock_settime requires root"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = True
        limits = {"max_item_bytes": 16 * 1024 * 1024, "max_nesting": 32, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["cargo:date", "posix:conformance"]
    elif name in PURE_FILTER_APPLETS:
        syscall_profile = "pure-filter"
        effects = ["none"]
        landlock_profile = "none-pure"
        landlock_rationale = "Pure filter operating on argv/stdin/stdout/time; seccomp pure-filter blocks filesystem mutations, sockets, and exec"
        child_policy = "no-child"
        env_policy = "sanitized"
        close_extra = True
        limits = {"max_item_bytes": 64 * 1024 * 1024, "max_nesting": 128, "max_entries": 65536, "max_expansion_ratio": 1}
        tests = ["posix:conformance", "cargo:rustbox-applets"]
    else:
        # FS_READER_APPLETS and any remaining read-only coreutils
        syscall_profile = "filesystem-reader"
        effects = ["filesystem-read"]
        if name in {"less", "more"}:
            effects.append("tty")
        landlock_profile = "read-only-inputs"
        landlock_rationale = "Read-only file/metadata/directory access; no writes, sockets, mount, or child exec"
        child_policy = "no-child"
        env_policy = "inherit" if name == "printenv" else "sanitized"
        close_extra = name not in {"less", "more"}
        limits = {"max_item_bytes": 128 * 1024 * 1024, "max_nesting": 256, "max_entries": 1_000_000, "max_expansion_ratio": 100}
        tests = ["posix:conformance", "cargo:rustbox-applets"]

    return {
        "name": name,
        "canonical": canonical,
        "module": mod,
        "entry": f"{mod}::{fn_name}",
        "family": family,
        "profiles": profiles,
        "maturity": default_maturity,
        "privilege": privilege,
        "effects": sorted(set(effects)),
        "execution": execution,
        "syscall_profile": syscall_profile,
        "landlock_profile": landlock_profile,
        "landlock_rationale": landlock_rationale,
        "child_policy": child_policy,
        "environment_policy": env_policy,
        "fd_policy": {
            "allowed_inherited": ["stdin", "stdout", "stderr"] if close_extra else "all",
            "close_extra_fds": close_extra,
            "cloexec_internal": True,
        },
        "input_limits": limits,
        "oracle": resolve_oracle(name, mod, releases),
        "tests": tests,
    }


def build_manifest(default_maturity: str = "quarantined") -> dict[str, Any]:
    entries = parse_native_applets()
    releases = load_releases()
    applets = [
        build_applet_record(name, mod, fn_name, releases, default_maturity=default_maturity)
        for (name, mod, fn_name) in entries
    ]
    return {
        "schema": 1,
        "policy_version": "phase-7-releasable" if default_maturity == "releasable" else "phase-0-frozen",
        "multicall_invariants": {
            "single_static_elf": True,
            "dt_needed_allowed": 0,
            "setuid_root_prohibited": True,
            "file_capabilities_prohibited": True,
            "mutable_runtime_policy_prohibited": True,
        },
        "profiles": {
            "kernel-builder": {
                "description": "Linux kernel build tool set (no privileged storage/mount/namespace mutators)",
                "release_profile": True,
                "families": [f for f, m in FAMILIES.items() if "kernel-builder" in m["profiles"]],
            },
            "modern-storage": {
                "description": "Modern block-device, partition, swap, mount, ACL/attr, and namespace administration tools",
                "release_profile": True,
                "families": [f for f, m in FAMILIES.items() if "modern-storage" in m["profiles"]],
            },
            "rustbox-target": {
                "description": "Reviewed union of kernel-builder and modern-storage (default single multicall product)",
                "release_profile": True,
                "families": [f for f, m in FAMILIES.items() if "rustbox-target" in m["profiles"]],
            },
            "audit-all": {
                "description": "CI-only build containing all translated applets and audit harnesses (never a release image)",
                "release_profile": False,
                "families": list(FAMILIES.keys()),
            },
        },
        "families": FAMILIES,
        "shared_helper_modules": SHARED_HELPER_MODULES,
        "dispatch_aliases": DISPATCH_ALIASES,
        "applets": applets,
    }


def validate_manifest(
    manifest: dict[str, Any],
    *,
    check_repo_bijection: bool = True,
    check_release: bool = False,
) -> list[str]:
    """Validate all 8 mandatory rejection rules from Section 6 of rustbox-security-plan.txt."""
    errors: list[str] = []

    if manifest.get("schema") != 1:
        errors.append(f"Unsupported schema version: {manifest.get('schema')}")

    inv = manifest.get("multicall_invariants", {})
    if not inv.get("setuid_root_prohibited") or not inv.get("file_capabilities_prohibited"):
        errors.append("multicall_invariants must prohibit setuid-root and file capabilities (S-04)")

    families = manifest.get("families", {})
    profiles = manifest.get("profiles", {})
    shared_helpers = manifest.get("shared_helper_modules", {})
    dispatch_aliases = manifest.get("dispatch_aliases", {})
    applets = manifest.get("applets", [])

    if not isinstance(applets, list) or not applets:
        errors.append("applets list must be non-empty")
        return errors

    # Rule 1 & 2: duplicate names, strictly sorted order, unambiguous aliases
    seen_names: set[str] = set()
    prev_name: str | None = None
    by_name: dict[str, dict[str, Any]] = {}
    for idx, rec in enumerate(applets):
        name = rec.get("name")
        if not isinstance(name, str) or not name:
            errors.append(f"applet[{idx}] missing non-empty string name")
            continue
        if name in seen_names:
            errors.append(f"Rule 1 violation: duplicate applet name '{name}'")
        seen_names.add(name)
        by_name[name] = rec
        if prev_name is not None and not (prev_name < name):
            errors.append(f"Rule 2 violation: applets not strictly sorted at '{prev_name}' >= '{name}'")
        prev_name = name

    # Check canonical aliases and dispatch aliases
    for rec in applets:
        name = rec.get("name", "")
        canon = rec.get("canonical")
        if canon not in by_name:
            errors.append(f"Rule 2 violation: applet '{name}' references unknown canonical '{canon}'")
        elif canon != name and by_name[canon].get("canonical") != canon:
            errors.append(f"Rule 2 violation: chained/ambiguous alias '{name}' -> '{canon}' -> '{by_name[canon].get('canonical')}'")

    for alias_name, target in dispatch_aliases.items():
        if alias_name in by_name:
            errors.append(f"Rule 2 violation: dispatch alias '{alias_name}' collides with registered applet")
        if target not in by_name:
            errors.append(f"Rule 2 violation: dispatch alias '{alias_name}' points to unknown applet '{target}'")

    # Validate each applet's required fields and rules 3, 5, 6, 7, 8
    used_modules: set[str] = set()
    for rec in applets:
        name = rec.get("name", "<unknown>")
        mod = rec.get("module", "")
        entry = rec.get("entry", "")
        family = rec.get("family", "")
        rec_profiles = rec.get("profiles", [])
        maturity = rec.get("maturity")
        priv = rec.get("privilege")
        effects = rec.get("effects", [])
        execution = rec.get("execution")
        sc_prof = rec.get("syscall_profile")
        ll_prof = rec.get("landlock_profile")
        ll_rat = rec.get("landlock_rationale", "")
        child_pol = rec.get("child_policy")
        env_pol = rec.get("environment_policy")
        fd_pol = rec.get("fd_policy")
        limits = rec.get("input_limits")
        oracle = rec.get("oracle")
        tests = rec.get("tests")

        if not mod or not entry.startswith(f"{mod}::"):
            errors.append(f"applet '{name}' has invalid module/entry: mod='{mod}' entry='{entry}'")
        used_modules.add(mod)

        # Rule 3: selected applets whose family/module is disabled in profile
        if family not in families:
            errors.append(f"Rule 3 violation: applet '{name}' belongs to unknown family '{family}'")
        else:
            for prof in rec_profiles:
                if prof not in profiles:
                    errors.append(f"Rule 3 violation: applet '{name}' references unknown profile '{prof}'")
                elif family not in profiles[prof].get("families", []):
                    errors.append(f"Rule 3 violation: applet '{name}' selected in profile '{prof}' whose family '{family}' is disabled")

        if maturity not in VALID_MATURITY:
            errors.append(f"applet '{name}' has invalid maturity '{maturity}'")

        # Rule 8: experimental or quarantined applets forbidden in release profiles when --check-release
        if check_release:
            in_release_prof = any(profiles.get(p, {}).get("release_profile") for p in rec_profiles)
            if in_release_prof and maturity in ("experimental", "quarantined"):
                errors.append(f"Rule 8 violation: applet '{name}' has maturity='{maturity}' in a release profile")

        # Validate privilege format
        is_privileged = False
        if isinstance(priv, str):
            if priv not in VALID_PRIVILEGE_STRS:
                errors.append(f"applet '{name}' has invalid privilege '{priv}'")
            is_privileged = priv in ("root-required", "root-optional")
        elif isinstance(priv, dict) and isinstance(priv.get("caps"), list) and priv["caps"]:
            is_privileged = True
        else:
            errors.append(f"applet '{name}' has invalid privilege specification: {priv!r}")

        if not isinstance(effects, list) or not effects or any(e not in VALID_EFFECTS for e in effects):
            errors.append(f"applet '{name}' has invalid effects: {effects!r}")

        if execution not in VALID_EXECUTION:
            errors.append(f"applet '{name}' has invalid execution policy '{execution}'")

        # Rule 5: privileged applets MUST have explicit privilege, syscall_profile, and landlock policy/rationale
        if sc_prof not in VALID_SYSCALL_PROFILES:
            errors.append(f"Rule 5 violation: applet '{name}' missing valid syscall_profile ('{sc_prof}')")
        if not isinstance(ll_prof, str) or not ll_prof:
            errors.append(f"Rule 5 violation: applet '{name}' missing landlock_profile")
        if isinstance(ll_prof, str) and ll_prof.startswith("none") and not (isinstance(ll_rat, str) and ll_rat.strip()):
            errors.append(f"Rule 5 violation: applet '{name}' uses '{ll_prof}' without landlock_rationale")
        if is_privileged:
            if execution != "exec-self":
                errors.append(f"Rule 5 violation: privileged applet '{name}' must use execution='exec-self', got '{execution}'")
            if env_pol == "inherit" and name not in {"nsenter", "unshare", "chroot", "setpriv", "nice"}:
                errors.append(f"Rule 5 violation: privileged applet '{name}' must sanitize environment")

        # Rule 6: privilege requests cannot be broader than recorded effects
        if is_privileged and not (set(effects) & PRIVILEGED_EFFECTS):
            errors.append(
                f"Rule 6 violation: applet '{name}' requests privilege '{priv}' broader than recorded effects {effects}"
            )

        if child_pol not in VALID_CHILD_POLICIES:
            errors.append(f"applet '{name}' has invalid child_policy '{child_pol}'")
        if env_pol not in VALID_ENV_POLICIES:
            errors.append(f"applet '{name}' has invalid environment_policy '{env_pol}'")
        if not isinstance(fd_pol, dict) or "cloexec_internal" not in fd_pol or "close_extra_fds" not in fd_pol:
            errors.append(f"applet '{name}' missing valid fd_policy")
        if not isinstance(limits, dict) or not all(
            k in limits for k in ("max_item_bytes", "max_nesting", "max_entries", "max_expansion_ratio")
        ):
            errors.append(f"applet '{name}' missing required input_limits keys")
        if not isinstance(oracle, dict) or not oracle.get("package") or not oracle.get("version"):
            errors.append(f"applet '{name}' missing pinned oracle metadata")

        # Rule 7: every sandboxed applet must list enforcement/regression tests
        if not isinstance(tests, list) or not tests:
            errors.append(f"Rule 7 violation: sandboxed applet '{name}' has no enforcement test targets")

    # Rule 4: check for orphan modules linked without a selected applet or shared helper declaration
    if check_repo_bijection:
        disk_modules = {
            p.stem
            for p in APPLETS_SRC.glob("*.rs")
            if p.stem not in {"lib", "generated_registry", "security_gate", "safe_fs"}
        }
        declared_modules = used_modules | set(shared_helpers.keys())
        orphans = sorted(disk_modules - declared_modules)
        if orphans:
            errors.append(f"Rule 4 violation: orphan module(s) not covered by manifest or shared_helper_modules: {orphans}")
        missing_files = sorted(declared_modules - disk_modules)
        if missing_files:
            errors.append(f"Rule 3 violation: manifest references non-existent module(s): {missing_files}")

        # 1:1 bijection with crates/rustbox-applets/src/lib.rs and src/lib.rs
        native_entries = parse_native_applets()
        native_map = {n: (m, f) for (n, m, f) in native_entries}
        top_names = set(parse_top_applets())

        if set(native_map.keys()) != seen_names:
            only_code = sorted(set(native_map.keys()) - seen_names)
            only_man = sorted(seen_names - set(native_map.keys()))
            errors.append(f"Manifest/NATIVE_APPLETS mismatch: only_in_code={only_code}, only_in_manifest={only_man}")
        if top_names != seen_names:
            only_top = sorted(top_names - seen_names)
            only_man = sorted(seen_names - top_names)
            errors.append(f"Manifest/APPLETS mismatch: only_in_src_lib={only_top}, only_in_manifest={only_man}")
        for n, (m, f) in native_map.items():
            if n in by_name and by_name[n].get("entry") != f"{m}::{f}":
                errors.append(f"Entry mismatch for '{n}': manifest={by_name[n].get('entry')} code={m}::{f}")

    return errors


def render_policy_doc(manifest: dict[str, Any]) -> str:
    applets = manifest["applets"]
    lines = [
        "# Rustbox Applet Security Policy (Generated)",
        "",
        "> Generated deterministically from `specs/applet-security-manifest.json` by `scripts/gen_security_manifest.py`.",
        "> Do not hand-edit this document.",
        "",
        "## Summary",
        "",
        f"- **Policy version:** `{manifest['policy_version']}`",
        f"- **Total registered applets:** `{len(applets)}`",
        f"- **Dispatch aliases:** `{len(manifest.get('dispatch_aliases', {}))}`",
        "",
        "## Build Profiles",
        "",
        "| Profile | Release? | Families | Applet Count |",
        "| --- | --- | --- | ---: |",
    ]
    for pname, pmeta in manifest["profiles"].items():
        cnt = sum(1 for a in applets if pname in a["profiles"])
        fams = ", ".join(f"`{f}`" for f in pmeta["families"])
        lines.append(f"| `{pname}` | {'yes' if pmeta['release_profile'] else 'no (CI-only)'} | {fams} | {cnt} |")

    # Counts by syscall class and privilege
    lines += [
        "",
        "## Syscall Effect Classes",
        "",
        "| Syscall Profile | Applet Count |",
        "| --- | ---: |",
    ]
    for sc in VALID_SYSCALL_PROFILES:
        cnt = sum(1 for a in applets if a["syscall_profile"] == sc)
        if cnt:
            lines.append(f"| `{sc}` | {cnt} |")

    lines += [
        "",
        "## Privileged Applets (`root-required` / `root-optional`)",
        "",
        "| Applet | Privilege | Syscall Profile | Landlock | Effects | Execution |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for a in applets:
        if a["privilege"] != "unprivileged-only":
            lines.append(
                f"| `{a['name']}` | `{a['privilege']}` | `{a['syscall_profile']}` | `{a['landlock_profile']}` | "
                f"{', '.join(a['effects'])} | `{a['execution']}` |"
            )

    lines += [
        "",
        "## Complete Applet Classification Table",
        "",
        "| Applet | Canonical | Family | Maturity | Privilege | Execution | Syscall Profile | Landlock | Child Policy | Env Policy | Oracle |",
        "| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for a in applets:
        ora = f"{a['oracle']['package']} {a['oracle']['version']}"
        lines.append(
            f"| `{a['name']}` | `{a['canonical']}` | `{a['family']}` | `{a['maturity']}` | "
            f"`{a['privilege']}` | `{a['execution']}` | `{a['syscall_profile']}` | `{a['landlock_profile']}` | "
            f"`{a['child_policy']}` | `{a['environment_policy']}` | `{ora}` |"
        )
    lines.append("")
    return "\n".join(lines)


def _rust_priv(priv: Any) -> str:
    if priv == "unprivileged-only":
        return "PrivilegeClass::UnprivilegedOnly"
    if priv == "root-required":
        return "PrivilegeClass::RootRequired"
    if priv == "root-optional":
        return "PrivilegeClass::RootOptional"
    return "PrivilegeClass::RootOptional"


def _rust_exec(ex: str) -> str:
    return {
        "in-process-required": "ExecutionClass::InProcessRequired",
        "in-process-safe": "ExecutionClass::InProcessSafe",
        "exec-self": "ExecutionClass::ExecSelf",
    }[ex]


def _rust_syscall(sc: str) -> str:
    return {
        "pure-filter": "SyscallClass::PureFilter",
        "filesystem-reader": "SyscallClass::FilesystemReader",
        "filesystem-writer": "SyscallClass::FilesystemWriter",
        "build-tool": "SyscallClass::BuildTool",
        "archive-tool": "SyscallClass::ArchiveTool",
        "process-inspector": "SyscallClass::ProcessInspector",
        "block-inspector": "SyscallClass::BlockInspector",
        "block-mutator": "SyscallClass::BlockMutator",
        "mount-admin": "SyscallClass::MountAdmin",
        "network-client": "SyscallClass::NetworkClient",
    }[sc]


def _rust_landlock(ll: str) -> str:
    return {
        "none-pure": "LandlockClass::NonePure",
        "read-only-inputs": "LandlockClass::ReadOnlyInputs",
        "write-targets": "LandlockClass::WriteTargets",
        "archive-extract": "LandlockClass::ArchiveExtract",
        "none-privileged-mount": "LandlockClass::NonePrivilegedMount",
        "none-raw-block": "LandlockClass::NoneRawBlock",
        "none-process-control": "LandlockClass::NoneProcessControl",
        "none-exec-children": "LandlockClass::NoneExecChildren",
    }[ll]


def _rust_child(ch: str) -> str:
    return {
        "no-child": "ChildClass::NoChild",
        "fixed-child-list": "ChildClass::FixedChildList",
        "unrestricted-reviewed": "ChildClass::UnrestrictedReviewed",
    }[ch]


def _rust_env(ev: str) -> str:
    return {
        "inherit": "EnvClass::Inherit",
        "sanitized": "EnvClass::Sanitized",
        "exact-allowlist": "EnvClass::ExactAllowlist",
        "empty": "EnvClass::Empty",
    }[ev]


def _rust_maturity(mat: str) -> str:
    return {
        "experimental": "MaturityClass::Experimental",
        "quarantined": "MaturityClass::Quarantined",
        "verified": "MaturityClass::Verified",
        "releasable": "MaturityClass::Releasable",
    }[mat]


def _cfg_for_families(fams: list[str]) -> str:
    uniq = sorted(set(fams))
    if len(uniq) == 1:
        return f'#[cfg(feature = "{uniq[0]}")]'
    inner = ", ".join(f'feature = "{f}"' for f in uniq)
    return f"#[cfg(any({inner}))]"


def render_generated_registry_rs(manifest: dict[str, Any]) -> str:
    applets = manifest["applets"]
    shared = manifest["shared_helper_modules"]
    mod_fams: dict[str, set[str]] = {}
    for a in applets:
        mod_fams.setdefault(a["module"], set()).add(a["family"])
    for hm, hfams in shared.items():
        mod_fams.setdefault(hm, set()).update(hfams)

    private_mods = {"bison_diag", "storage_help"}

    lines = [
        "// SPDX-License-Identifier: GPL-3.0-or-later",
        "// AUTO-GENERATED from specs/applet-security-manifest.json by scripts/gen_security_manifest.py.",
        "// Do not hand-edit this file.",
        "",
        "use rustbox_sys::Sys;",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum PrivilegeClass {",
        "    UnprivilegedOnly,",
        "    RootOptional,",
        "    RootRequired,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum ExecutionClass {",
        "    InProcessRequired,",
        "    InProcessSafe,",
        "    ExecSelf,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum SyscallClass {",
        "    PureFilter,",
        "    FilesystemReader,",
        "    FilesystemWriter,",
        "    BuildTool,",
        "    ArchiveTool,",
        "    ProcessInspector,",
        "    BlockInspector,",
        "    BlockMutator,",
        "    MountAdmin,",
        "    NetworkClient,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum LandlockClass {",
        "    NonePure,",
        "    ReadOnlyInputs,",
        "    WriteTargets,",
        "    ArchiveExtract,",
        "    NonePrivilegedMount,",
        "    NoneRawBlock,",
        "    NoneProcessControl,",
        "    NoneExecChildren,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum ChildClass {",
        "    NoChild,",
        "    FixedChildList,",
        "    UnrestrictedReviewed,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum EnvClass {",
        "    Inherit,",
        "    Sanitized,",
        "    ExactAllowlist,",
        "    Empty,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub enum MaturityClass {",
        "    Experimental,",
        "    Quarantined,",
        "    Verified,",
        "    Releasable,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct InputLimitsPolicy {",
        "    pub max_item_bytes: u64,",
        "    pub max_nesting: u32,",
        "    pub max_entries: u64,",
        "    pub max_expansion_ratio: u32,",
        "}",
        "",
        "#[derive(Clone, Copy, Debug, PartialEq, Eq)]",
        "pub struct AppletPolicy {",
        "    pub canonical: &'static str,",
        "    pub family: &'static str,",
        "    pub maturity: MaturityClass,",
        "    pub privilege: PrivilegeClass,",
        "    pub execution: ExecutionClass,",
        "    pub syscall: SyscallClass,",
        "    pub landlock: LandlockClass,",
        "    pub child: ChildClass,",
        "    pub env: EnvClass,",
        "    pub close_extra_fds: bool,",
        "    pub cloexec_internal: bool,",
        "    pub limits: &'static InputLimitsPolicy,",
        "}",
        "",
        "pub type NativeAppletFn = fn(program_name: &[u8], args: &[&[u8]], sys: &mut dyn Sys) -> i32;",
        "",
        "pub struct NativeApplet {",
        "    pub name: &'static str,",
        "    pub run: NativeAppletFn,",
        "    pub policy: AppletPolicy,",
        "}",
        "",
        "pub const fn active_profile_name() -> &'static str {",
        '    #[cfg(feature = "profile-audit-all")]',
        '    { return "audit-all"; }',
        '    #[cfg(all(not(feature = "profile-audit-all"), feature = "profile-rustbox-target"))]',
        '    { return "rustbox-target"; }',
        '    #[cfg(all(not(feature = "profile-rustbox-target"), feature = "profile-kernel-builder"))]',
        '    { return "kernel-builder"; }',
        '    #[cfg(all(not(feature = "profile-rustbox-target"), not(feature = "profile-kernel-builder"), feature = "profile-modern-storage"))]',
        '    { return "modern-storage"; }',
        '    #[cfg(not(any(feature = "profile-audit-all", feature = "profile-rustbox-target", feature = "profile-kernel-builder", feature = "profile-modern-storage")))]',
        '    { return "custom-minimal"; }',
        "}",
        "",
        "// Feature-gated applet and shared-helper modules (S-03: unselected families are not compiled or linked).",
    ]

    for mod_name in sorted(mod_fams.keys()):
        vis = "pub(crate) mod" if mod_name in private_mods else "pub mod"
        if mod_name == "common":
            lines.append(f"{vis} {mod_name};")
        else:
            lines.append(_cfg_for_families(sorted(mod_fams[mod_name])))
            lines.append(f"{vis} {mod_name};")

    lines += [
        "",
        "// Sorted registry with mandatory immutable AppletPolicy per compiled applet (S-01, S-02).",
        "pub static NATIVE_APPLETS: &[NativeApplet] = &[",
    ]
    for a in applets:
        lim = a["input_limits"]
        fdp = a["fd_policy"]
        lines.append(f'    #[cfg(feature = "{a["family"]}")]')
        lines.append(
            f'    NativeApplet {{ name: "{a["name"]}", run: {a["entry"]}, policy: AppletPolicy {{ '
            f'canonical: "{a["canonical"]}", family: "{a["family"]}", '
            f'maturity: {_rust_maturity(a["maturity"])}, '
            f'privilege: {_rust_priv(a["privilege"])}, '
            f'execution: {_rust_exec(a["execution"])}, '
            f'syscall: {_rust_syscall(a["syscall_profile"])}, '
            f'landlock: {_rust_landlock(a["landlock_profile"])}, '
            f'child: {_rust_child(a["child_policy"])}, '
            f'env: {_rust_env(a["environment_policy"])}, '
            f'close_extra_fds: {"true" if fdp["close_extra_fds"] else "false"}, '
            f'cloexec_internal: {"true" if fdp["cloexec_internal"] else "false"}, '
            f'limits: &InputLimitsPolicy {{ '
            f'max_item_bytes: {lim["max_item_bytes"]}, '
            f'max_nesting: {lim["max_nesting"]}, '
            f'max_entries: {lim["max_entries"]}, '
            f'max_expansion_ratio: {lim["max_expansion_ratio"]} '
            f'}} }} }},'
        )
    lines += [
        "];",
        "",
    ]
    return "\n".join(lines)


def render_generated_top_rs(manifest: dict[str, Any]) -> str:
    applets = manifest["applets"]
    lines = [
        "// SPDX-License-Identifier: GPL-3.0-or-later",
        "// AUTO-GENERATED from specs/applet-security-manifest.json by scripts/gen_security_manifest.py.",
        "// Do not hand-edit this file.",
        "",
        "pub static APPLETS: &[Applet] = &[",
    ]
    for a in applets:
        lines.append(f'    #[cfg(feature = "{a["family"]}")]')
        lines.append(f'    native_applet!("{a["name"]}"),')
    lines += [
        "];",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Rustbox applet security manifest generator & validator")
    ap.add_argument("--bootstrap", action="store_true", help="Generate specs/applet-security-manifest.json and docs/security-policy.md")
    ap.add_argument("--maturity", default="quarantined", choices=VALID_MATURITY, help="Default maturity for --bootstrap")
    ap.add_argument("--validate", action="store_true", help="Validate specs/applet-security-manifest.json")
    ap.add_argument("--check-release", action="store_true", help="Also enforce Rule 8 (no quarantined/experimental applets in release profiles)")
    ap.add_argument("--emit-doc", action="store_true", help="Regenerate docs/security-policy.md from existing manifest")
    ap.add_argument("--generate-rust", action="store_true", help="Generate Rust registry & policy tables from existing manifest")
    args = ap.parse_args()

    if args.bootstrap:
        manifest = build_manifest(default_maturity=args.maturity)
        errs = validate_manifest(manifest, check_repo_bijection=True, check_release=args.check_release)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
        MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        POLICY_DOC_PATH.parent.mkdir(parents=True, exist_ok=True)
        POLICY_DOC_PATH.write_text(render_policy_doc(manifest), encoding="utf-8")
        print(f"Wrote {MANIFEST_PATH} ({len(manifest['applets'])} applets) and {POLICY_DOC_PATH}")
        return 0

    if not MANIFEST_PATH.is_file():
        print(f"Missing manifest: {MANIFEST_PATH}", file=sys.stderr)
        return 1
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))

    if args.generate_rust:
        errs = validate_manifest(manifest, check_repo_bijection=False, check_release=args.check_release)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        GEN_APPLETS_RS.write_text(render_generated_registry_rs(manifest), encoding="utf-8")
        GEN_TOP_RS.write_text(render_generated_top_rs(manifest), encoding="utf-8")
        print(f"Wrote {GEN_APPLETS_RS} and {GEN_TOP_RS} ({len(manifest['applets'])} applets)")

    if args.emit_doc:
        POLICY_DOC_PATH.parent.mkdir(parents=True, exist_ok=True)
        POLICY_DOC_PATH.write_text(render_policy_doc(manifest), encoding="utf-8")
        print(f"Wrote {POLICY_DOC_PATH}")

    if args.validate or args.check_release or (not args.emit_doc and not args.generate_rust):
        errs = validate_manifest(manifest, check_repo_bijection=True, check_release=args.check_release)
        if errs:
            for e in errs:
                print(f"ERROR: {e}", file=sys.stderr)
            return 1
        print(
            f"Manifest valid: {len(manifest['applets'])} applets, "
            f"{len(manifest['families'])} families, "
            f"{len(manifest['profiles'])} profiles "
            f"(release_gate={'ON' if args.check_release else 'phase0-bootstrap'})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
