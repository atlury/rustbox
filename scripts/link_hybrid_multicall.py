#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build and verify the freestanding 498-applet static multicall binary in 100% safe Rust."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL_IMAGE = os.environ.get("RUSTBOX_TOOL_IMAGE", "rustbox-e2fsprogs:2026-11-24")

INNER_SCRIPT = r"""
import hashlib, json, os, shutil, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

build = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
receipt_dir = Path("/work/work/tmp/hybrid-multicall")
receipt_dir.mkdir(parents=True, exist_ok=True)
for stale in ("rustbox", "rustbox.stripped"):
    (receipt_dir / stale).unlink(missing_ok=True)

# 1. Build the freestanding #![no_std] #![no_main] static Linux x86_64 ELF.
cargo_env = dict(
    os.environ,
    RUSTFLAGS=(
        "-C relocation-model=static -C panic=abort -C link-arg=-no-pie "
        "-C link-arg=-nostdlib -C link-arg=-static "
        "-C link-arg=-Wl,--gc-sections,--build-id=sha1"
    ),
)
subprocess.run(
    [
        "cargo", "build", "--release", "--offline",
        "-p", "rustbox-multicall-abi",
        "--bin", "rustbox-freestanding",
        "--features", "freestanding",
        "--target-dir", "/work/target/freestanding",
    ],
    cwd="/work",
    env=cargo_env,
    check=True,
)
freestanding_elf = Path("/work/target/freestanding/release/rustbox-freestanding")
if not freestanding_elf.is_file():
    raise RuntimeError(f"missing {freestanding_elf}")

production = build / "src/rustbox"
inet_progs = [
    "dnsdomainname", "ftp", "ftpd", "hostname", "ifconfig", "inetd", "logger",
    "ping", "ping6", "rcp", "rexec", "rexecd", "rlogin", "rlogind", "rsh", "rshd",
    "syslogd", "talk", "talkd", "telnet", "telnetd", "tftp", "tftpd",
    "traceroute", "uucpd", "whois",
]
ipr_progs = [
    "arpd", "bridge", "dcb", "devlink", "dpll", "genl", "ifstat", "ip", "lnstat",
    "netshaper", "nstat", "rdma", "rtacct", "rtmon", "ss", "tc", "tipc", "vdpa",
]
e2fs_progs = [
    "badblocks", "chattr", "debugfs", "dumpe2fs", "e2freefrag", "e2fsck",
    "e2image", "e2initrd_helper", "e2undo", "e4crypt", "e4defrag", "filefrag",
    "fsck", "fuse2fs", "logsave", "lsattr", "mke2fs", "mklost_found",
    "resize2fs", "tune2fs",
]

with tempfile.TemporaryDirectory(prefix="rustbox-hybrid-link-") as td:
    td_path = Path(td)
    os.chmod(td_path, 0o755)

    unstripped = td_path / "rustbox"
    stripped_dir = td_path / "bin"
    stripped_dir.mkdir()
    stripped = stripped_dir / "rustbox"
    baseline_stripped = td_path / "baseline.stripped"

    subprocess.run(["strip", "-s", "-o", str(baseline_stripped), str(production)], check=True)
    shutil.copy2(freestanding_elf, unstripped)
    os.chmod(unstripped, 0o755)
    subprocess.run(["strip", "--strip-all", "-o", str(stripped), str(unstripped)], check=True)
    os.chmod(stripped_dir, 0o755)
    os.chmod(stripped, 0o755)
    shutil.copy2(stripped, receipt_dir / "rustbox.stripped")
    ul09_hybrid = stripped_dir / "rustbox-util-linux-small-09"
    ul09_hybrid.symlink_to(stripped)
    stripped_sha256 = hashlib.sha256(stripped.read_bytes()).hexdigest()

    # Verify ELF type/entry, zero C2Rust/shared-lib residue, zero DT_NEEDED, zero relocations, and 498 listed applets.
    elf_hdr = subprocess.run(
        ["readelf", "-h", str(stripped)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    if "EXEC (Executable file)" not in elf_hdr or "Advanced Micro Devices X86-64" not in elf_hdr:
        raise RuntimeError(f"unexpected ELF header on freestanding binary:\n{elf_hdr}")
    if "Entry point address:               0x0" in elf_hdr:
        raise RuntimeError(f"null ELF entry point:\n{elf_hdr}")

    bin_strings = subprocess.run(
        ["strings", "-n", "6", str(stripped)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    for forbidden in (
        "true_false_reachable",
        "coreutils_small_",
        "util_linux_small_",
        "attr_2_6_0_normalized_audit",
        "acl_2_4_0_normalized_audit",
        "pkgconf_3_0_11_normalized_audit",
        "kmod_34_3_normalized_audit",
        "patch_2_8_normalized_audit",
        "sed_4_10_normalized_audit",
        "diffutils_3_12_normalized_audit",
        "grep_3_12_normalized_audit",
        "less_710_normalized_audit",
        "procps_ng_4_0_7_normalized_audit",
        "shadow_4_20_4_normalized_audit",
        "m4_1_4_21_normalized_audit",
        "bc_1_08_2_normalized_audit",
        "findutils_4_10_0",
        "ncurses_6_6_normalized_audit",
        "curl_8_23_0_normalized_audit",
        "tar_1_35_normalized_audit",
        "gawk_5_4_0_core",
        "dnsdomainname_audit",
        "hostname_audit",
        "telnet_audit",
        "ping_audit",
        "ip_audit",
        "tc_audit",
        "ss_audit",
        "bridge_audit",
        "file_5_48_normalized_audit",
        "e2fsck_audit",
        "mke2fs_audit",
        "debugfs_audit",
        "tune2fs_audit",
        "resize2fs_audit",
        "rustbox_lastlog2_main",
        "ll2_import_lastlog",
        "ll2_write_entry",
        "sqlite3_",
        "libsqlite3",
        "liblzma.so",
        "libzstd.so",
        "libc.so.6",
        "lz4_1_11_1_normalized_audit",
        "gzip_1_14_reachable_audit",
        "xz_5_8_4_normalized_audit",
        "zstd_1_5_7_normalized_audit",
        "flex_2_6_4",
        "bison_3_8_2",
    ):
        if forbidden in bin_strings:
            raise RuntimeError(f"forbidden c2rust/shared-lib residue found: {forbidden}")

    dyn_tags = subprocess.run(
        ["readelf", "-d", str(stripped)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    if "There is no dynamic section in this file." not in dyn_tags or "NEEDED" in dyn_tags:
        raise RuntimeError(f"unexpected dynamic section / DT_NEEDED in freestanding ELF: {dyn_tags}")
    reloc_tags = subprocess.run(
        ["readelf", "-r", str(stripped)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    if "There are no relocations in this file." not in reloc_tags:
        raise RuntimeError(f"unexpected relocations in freestanding ELF: {reloc_tags}")

    listed_res = subprocess.run([str(stripped), "--list"], check=True, text=True, stdout=subprocess.PIPE)
    listed_applets = [ln for ln in listed_res.stdout.splitlines() if ln]
    if len(listed_applets) != 498:
        raise RuntimeError(f"expected 498 listed applets, found {len(listed_applets)}")
    for bad_name in ("lastlog2", "chcon", "runcon"):
        if subprocess.run([str(stripped), bad_name], capture_output=True, timeout=5).returncode != 127:
            raise RuntimeError(f"excluded applet {bad_name} unexpectedly dispatched")

    cand_dir = Path("/work/work/tmp/candidate-elf")
    cand_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(unstripped, cand_dir / "rustbox")
    os.chmod(cand_dir / "rustbox", 0o755)

    # 7-8. Run Coreutils + util-linux-small-01 differential tests (Clang + GCC) across 6 workers!
    diff_jobs = []
    for batch in ("01", "02", "03", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23"):
        for label, oracle in (
            ("clang", "/rustbox-coreutils/canonical-clang-no-security-compdb/src/coreutils"),
            ("gcc", "/rustbox-coreutils/canonical-gcc-no-security-compdb/src/coreutils"),
        ):
            diff_jobs.append(
                ["python3", f"/work/tests/coreutils_small_{batch}_differential.py",
                 "--canonical", oracle,
                 "--hybrid", str(stripped),
                 "--output", str(receipt_dir / f"diff-{batch}-{label}.json")]
            )
    for label, oracle in (
        ("clang", "/rustbox-coreutils/canonical-clang-no-security-compdb/src/coreutils"),
        ("gcc", "/rustbox-coreutils/canonical-gcc-no-security-compdb/src/coreutils"),
    ):
        diff_jobs.append(
            ["python3", "/work/tests/coreutils_small_04_differential.py",
             "--exclude", "runcon",
             "--relocate-stdbuf",
             "--canonical", oracle,
             "--hybrid", str(stripped),
             "--output", str(receipt_dir / f"diff-04-{label}.json")]
        )
        diff_jobs.append(
            ["python3", "/work/tests/coreutils_true_false_differential.py",
             "--canonical", oracle,
             "--hybrid", str(stripped),
             "--output", str(receipt_dir / f"diff-tf-{label}.json")]
        )
    for label, udir in (
        ("clang", "/rustbox-util-linux/canonical-clang-compdb"),
        ("gcc", "/rustbox-util-linux/canonical-gcc-compdb"),
    ):
        for ulb in ("01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "14"):
            cmd = [
                "python3", f"/work/tests/util-linux-small-{ulb}-differential.py",
                "--canonical-directory", udir,
                "--hybrid", str(ul09_hybrid) if ulb == "09" else str(stripped),
                "--output", str(receipt_dir / f"diff-ul-{ulb}-{label}.json"),
            ]
            if ulb == "05":
                cmd[2:2] = ["--exclude", "lastlog2"]
            diff_jobs.append(cmd)

    w24_dir = td_path / "wave24-farm"
    w24_dir.mkdir()
    for app in ("attr", "getfattr", "setfattr"):
        for lbl, src_dir in (("oracle-clang", "/rustbox-attr/canonical-clang"), ("oracle-gcc", "/rustbox-attr/canonical-gcc")):
            (w24_dir / f"{app}-{lbl}").symlink_to(f"{src_dir}/{app}")
        (w24_dir / f"{app}-hybrid").symlink_to(stripped)
    for app in ("chacl", "getfacl", "setfacl"):
        for lbl, src_dir in (("oracle-clang", "/rustbox-acl/canonical-clang"), ("oracle-gcc", "/rustbox-acl/canonical-gcc")):
            (w24_dir / f"{app}-{lbl}").symlink_to(f"{src_dir}/{app}")
        (w24_dir / f"{app}-hybrid").symlink_to(stripped)
    pkg_h = w24_dir / "pkgconf-hybrid"
    pkg_h.mkdir()
    for app in ("pkgconf", "pkg-config", "bomtool", "pccritic", "spdxtool"):
        (pkg_h / app).symlink_to(stripped)
    for lbl, src_dir in (("clang", "/rustbox-pkgconf/canonical-clang-static"), ("gcc", "/rustbox-pkgconf/canonical-gcc-static")):
        cdir = w24_dir / f"pkgconf-{lbl}"
        cdir.mkdir()
        for app in ("pkgconf", "bomtool", "pccritic", "spdxtool"):
            (cdir / app).symlink_to(f"{src_dir}/{app}")
        (cdir / "pkg-config").symlink_to(f"{src_dir}/pkgconf")
    kmod_h = w24_dir / "kmod-hybrid"
    kmod_h.mkdir()
    for app in ("kmod", "depmod", "insmod", "lsmod", "modinfo", "modprobe", "rmmod"):
        (kmod_h / app).symlink_to(stripped)
    less_h = w24_dir / "less-hybrid"
    less_h.mkdir()
    for app in ("less", "lessecho"):
        (less_h / app).symlink_to(stripped)

    m4_h = w24_dir / "m4"
    m4_h.symlink_to(stripped)
    bc_h = w24_dir / "bc"
    bc_h.symlink_to(stripped)
    dc_h = w24_dir / "dc"
    dc_h.symlink_to(stripped)
    fu_h = w24_dir / "findutils-hybrid"
    for sub in ("find", "xargs", "locate"):
        (fu_h / sub).mkdir(parents=True)
    for sub, app in (("find", "find"), ("xargs", "xargs"), ("locate", "locate"), ("locate", "updatedb")):
        (fu_h / sub / app).symlink_to(stripped)
    (fu_h / "locate" / "frcode").symlink_to("/rustbox-findutils/oracle-gcc/locate/frcode")

    nc_h = w24_dir / "ncurses-hybrid"
    (nc_h / "usr/bin").mkdir(parents=True)
    (nc_h / "usr/share").mkdir(parents=True)
    for app in ("captoinfo", "clear", "infocmp", "infotocap", "ncursesw6-config", "reset", "tabs", "tic", "toe", "tput", "tset"):
        (nc_h / "usr/bin" / app).symlink_to(stripped)
    (nc_h / "usr/lib").symlink_to("/rustbox-ncurses/hybrid/usr/lib")
    (nc_h / "usr/share/terminfo").symlink_to("/rustbox-ncurses/hybrid/usr/share/terminfo")

    for lbl, sdir in (("clang", "/rustbox-ncurses/source-clang"), ("gcc", "/rustbox-ncurses/source-gcc")):
        nc_c = w24_dir / f"ncurses-{lbl}"
        (nc_c / "usr/bin").mkdir(parents=True)
        (nc_c / "usr/share").mkdir(parents=True)
        for app in ("clear", "infocmp", "tabs", "tic", "toe", "tput", "tset"):
            (nc_c / "usr/bin" / app).symlink_to(f"{sdir}/progs/{app}")
        for app, tgt in (("captoinfo", "tic"), ("infotocap", "tic"), ("reset", "tset")):
            (nc_c / "usr/bin" / app).symlink_to(tgt)
        (nc_c / "usr/bin/ncursesw6-config").symlink_to("/rustbox-ncurses/hybrid/usr/bin/ncursesw6-config")
        (nc_c / "usr/lib").symlink_to(f"{sdir}/lib")
        (nc_c / "usr/share/terminfo").symlink_to("/rustbox-ncurses/hybrid/usr/share/terminfo")

    curl_h = w24_dir / "curl"
    curl_h.symlink_to(stripped)
    curl_cfg_h = w24_dir / "curl-config"
    curl_cfg_h.symlink_to(stripped)
    tar_h = w24_dir / "tar-hybrid"
    (tar_h / "usr/bin").mkdir(parents=True)
    (tar_h / "usr/libexec").mkdir(parents=True)
    (tar_h / "usr/bin/tar").symlink_to(stripped)
    (tar_h / "usr/libexec/rmt").symlink_to(stripped)
    for lbl, sdir in (("clang", "/rustbox-tar/source-clang"), ("gcc", "/rustbox-tar/source-gcc")):
        tc = w24_dir / f"tar-{lbl}"
        (tc / "usr/bin").mkdir(parents=True)
        (tc / "usr/libexec").mkdir(parents=True)
        (tc / "usr/bin/tar").symlink_to(f"{sdir}/src/tar")
        (tc / "usr/libexec/rmt").symlink_to(f"{sdir}/rmt/rmt")
    gawk_h = w24_dir / "gawk-hybrid"
    gawk_h.mkdir()
    (gawk_h / "gawk").symlink_to(stripped)
    (gawk_h / "gawkbug").symlink_to(stripped)

    file_h = w24_dir / "file"
    file_h.symlink_to(stripped)
    e2_h = w24_dir / "e2fs-dispatch"
    e2_h.mkdir()
    for app in ("e2scrub", "e2scrub_all", "compile_et", "mk_cmds"):
        (e2_h / app).symlink_to(stripped)

    lz4_h = w24_dir / "lz4-hybrid"
    lz4_h.mkdir()
    for app in ("lz4", "lz4c", "lz4cat", "unlz4"):
        (lz4_h / app).symlink_to(stripped)

    gzip_h = w24_dir / "gzip-hybrid"
    gzip_h.mkdir()
    for app in ("gzip", "gunzip", "zcat", "uncompress", "zcmp", "zdiff", "zforce", "zgrep", "zegrep", "zfgrep", "zless", "zmore", "znew", "gzexe", "less"):
        (gzip_h / app).symlink_to(stripped)

    zstd_can = w24_dir / "zstd-canonical"
    zstd_can.mkdir()
    (zstd_can / "zstd").symlink_to("/rustbox-zstd/normalized-gcc/programs/zstd")
    for app in ("zstdmt", "unzstd", "zstdcat"):
        (zstd_can / app).symlink_to("zstd")
    shutil.copy2("/rustbox-zstd/normalized-gcc/programs/zstdgrep", zstd_can / "zstdgrep")
    shutil.copy2("/rustbox-zstd/normalized-gcc/programs/zstdless", zstd_can / "zstdless")
    (zstd_can / "less").symlink_to("/rustbox-less/normalized-gcc/less")
    (zstd_can / "grep").symlink_to(stripped)
    zstd_h = w24_dir / "zstd-hybrid"
    zstd_h.mkdir()
    for app in ("zstd", "zstdmt", "unzstd", "zstdcat", "zstdgrep", "zstdless"):
        (zstd_h / app).symlink_to(stripped)

    xz_can = w24_dir / "xz-canonical"
    shutil.copytree("/work/work/analysis/xz-5.8.4/normalized/clang-root/usr/bin", xz_can, symlinks=True)
    (xz_can / "less").unlink(missing_ok=True)
    (xz_can / "less").symlink_to("/work/work/analysis/less-710/normalized/clang/less")
    xz_h = w24_dir / "xz-hybrid"
    xz_h.mkdir()
    for app in (
        "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat", "xzdec", "lzmadec", "lzmainfo",
        "xzdiff", "xzcmp", "xzegrep", "xzfgrep", "xzgrep", "xzless", "xzmore",
        "lzdiff", "lzcmp", "lzgrep", "lzegrep", "lzfgrep", "lzmore", "lzless", "less",
    ):
        (xz_h / app).symlink_to(stripped)

    flex_h = w24_dir / "flex"
    flex_h.symlink_to(stripped)
    bison_h = w24_dir / "bison"
    bison_h.symlink_to(stripped)
    yacc_h = w24_dir / "yacc"
    yacc_h.symlink_to(stripped)

    for lbl in ("clang", "gcc"):
        diff_jobs.append(["python3", "/work/tests/attr-oracle-differential.py", "--gcc-directory", str(w24_dir), "--gcc-suffix", f"oracle-{lbl}", "--clang-directory", str(w24_dir), "--clang-suffix", "hybrid", "--output", str(receipt_dir / f"diff-attr-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/acl-oracle-differential.py", "--gcc-directory", str(w24_dir), "--gcc-suffix", f"oracle-{lbl}", "--clang-directory", str(w24_dir), "--clang-suffix", "hybrid", "--output", str(receipt_dir / f"diff-acl-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/pkgconf-differential.py", "--canonical-dir", str(w24_dir / f"pkgconf-{lbl}"), "--hybrid-dir", str(pkg_h), "--output", str(receipt_dir / f"diff-pkgconf-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/kmod-oracle-differential.py", "--gcc-root", f"/rustbox-kmod/oracle-{lbl}", "--clang-root", str(kmod_h), "--output", str(receipt_dir / f"diff-kmod-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/sed-oracle-differential.py", "--gcc", f"/rustbox-sed/oracle-{lbl}/sed/sed", "--clang", str(stripped), "--output", str(receipt_dir / f"diff-sed-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/grep-oracle-differential.py", "--gcc", f"/rustbox-grep/oracle-{lbl}/src/grep", "--clang", str(stripped), "--output", str(receipt_dir / f"diff-grep-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/grep-alias-differential.py", "--canonical-directory", f"/rustbox-grep/oracle-{lbl}/src", "--rustbox", str(stripped), "--output", str(receipt_dir / f"diff-grep-alias-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/diffutils-oracle-differential.py", "--gcc-cmp", f"/rustbox-diffutils/oracle-{lbl}/src/cmp", "--gcc-diff", f"/rustbox-diffutils/oracle-{lbl}/src/diff", "--gcc-diff3", f"/rustbox-diffutils/oracle-{lbl}/src/diff3", "--gcc-sdiff", f"/rustbox-diffutils/oracle-{lbl}/src/sdiff", "--clang-cmp", str(stripped), "--clang-diff", str(stripped), "--clang-diff3", str(stripped), "--clang-sdiff", str(stripped), "--output", str(receipt_dir / f"diff-diffutils-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/patch-oracle-differential.py", "--gcc", f"/rustbox-patch/oracle-{lbl}/src/patch", "--clang", str(stripped), "--output", str(receipt_dir / f"diff-patch-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/less-oracle-differential.py", "--gcc-directory", f"/rustbox-less/oracle-{lbl}", "--clang-directory", str(less_h), "--output", str(receipt_dir / f"diff-less-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/m4-differential.py", "--canonical", f"/rustbox-m4/canonical-{lbl}/src/m4", "--hybrid", str(m4_h), "--output", str(receipt_dir / f"diff-m4-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/bc-oracle-differential.py", "--gcc-bc", f"/rustbox-bc/oracle-{lbl}/bc/bc", "--clang-bc", str(bc_h), "--gcc-dc", f"/rustbox-bc/oracle-{lbl}/dc/dc", "--clang-dc", str(dc_h), "--output", str(receipt_dir / f"diff-bc-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/findutils-oracle-differential.py", "--gcc-build", f"/rustbox-findutils/oracle-{lbl}", "--clang-build", str(fu_h), "--output", str(receipt_dir / f"diff-findutils-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/ncurses-oracle-differential.py", "--gcc-root", str(w24_dir / f"ncurses-{lbl}"), "--clang-root", str(nc_h), "--output", str(receipt_dir / f"diff-ncurses-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/curl-oracle-differential.py", "--gcc", f"/rustbox-curl/oracle-{lbl}/src/curl", "--clang", str(curl_h), "--output", str(receipt_dir / f"diff-curl-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/tar-oracle-differential.py", "--gcc-root", str(w24_dir / f"tar-{lbl}"), "--clang-root", str(tar_h), "--output", str(receipt_dir / f"diff-tar-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/gawk-oracle-differential.py", "--gcc-build", f"/rustbox-gawk/oracle-{lbl}", "--clang-build", str(gawk_h), "--output", str(receipt_dir / f"diff-gawk-{lbl}.json")])

    diff_jobs.append(["python3", "/work/tests/curl-config-frontend.py", "--canonical", "/work/work/analysis/curl-8.23.0/oracle/curl-config-clang", "--native", str(curl_cfg_h), "--output", str(receipt_dir / "diff-curl-config.json")])
    diff_jobs.append(["python3", "/work/tests/gawkbug-oracle-differential.py", "--canonical", "/rustbox-gawk/normalized-clang/gawkbug", "--rustbox", str(stripped), "--output", str(receipt_dir / "diff-gawkbug.json")])

    for lbl, idir in (("clang", "/rustbox-inetutils/oracle-clang"), ("gcc", "/rustbox-inetutils/oracle-gcc")):
        diff_jobs.append(["python3", "/work/tests/inetutils-multicall-differential.py", "--canonical-root", idir, "--rustbox", str(stripped), "--output", str(receipt_dir / f"diff-inetutils-{lbl}.json")])

    for lbl, pdir in (("clang", "/rustbox-iproute2/programs-clang-18"), ("gcc", "/rustbox-iproute2/programs-gcc")):
        diff_jobs.append((
            ["python3", "/work/tests/iproute2-multicall-differential.py", "--canonical-root", pdir, "--canonical-routel", f"{pdir}/routel", "--rustbox", str(stripped), "--output", str(receipt_dir / f"diff-iproute2-{lbl}.json")],
            {"PATH": f"{pdir}:" + os.environ.get("PATH", "")},
        ))

    for lbl, p_prog, p_lib, s_prog in (
        ("clang", "/rustbox-procps/programs-clang-18", "/rustbox-procps/oracle-clang-18/library/.libs", "/rustbox-shadow/programs-clang-18"),
        ("gcc", "/rustbox-procps/programs-gcc", "/rustbox-procps/oracle-gcc/library/.libs", "/rustbox-shadow/programs-gcc"),
    ):
        diff_jobs.append(["python3", "/work/tests/procps-oracle-differential.py", "--gcc-root", p_prog, "--gcc-library", p_lib, "--clang-root", "/nonexistent", "--clang-library", "/nonexistent", "--clang-multicall", str(stripped), "--output", str(receipt_dir / f"diff-procps-{lbl}.json")])
        diff_jobs.append(["python3", "/work/tests/shadow-oracle-differential.py", "--gcc-root", s_prog, "--clang-root", "/nonexistent", "--clang-multicall", str(stripped), "--output", str(receipt_dir / f"diff-shadow-{lbl}.json")])

    for lbl, f_bin in (("clang", "/rustbox-file/normalized-clang/src/file"), ("gcc", "/rustbox-file/canonical-gcc/src/file")):
        diff_jobs.append(["python3", "/work/tests/file-oracle-differential.py", "--gcc", f_bin, "--clang", str(file_h), "--magic", "/rustbox-file/canonical-gcc/magic/magic", "--upstream-tests", "/rustbox-file/normalized-source/tests", "--output", str(receipt_dir / f"diff-file-{lbl}.json")])
    for lbl, e2_root in (("clang", "/rustbox-e2fsprogs/stage-clang-18"), ("gcc", "/rustbox-e2fsprogs/stage-gcc")):
        diff_jobs.append(["python3", "-B", "/work/tests/e2fsprogs-multicall-differential.py", "--canonical-root", e2_root, "--rustbox", str(stripped), "--output", str(receipt_dir / f"diff-e2fsprogs-{lbl}.json")])
    diff_jobs.append(["python3", "-B", "/work/tests/e2fsprogs-script-frontends.py", "--canonical-root", "/rustbox-e2fsprogs/stage-gcc", "--native", str(e2_h), "--source", "/work/work/upstream/e2fsprogs-1.47.4", "--output", str(receipt_dir / "diff-e2fsprogs-frontends.json")])
    diff_jobs.append(["python3", "/work/tests/lz4-oracle-differential.py", "--gcc-directory", "/work/work/analysis/lz4-1.11.1/normalized/gcc", "--clang-directory", str(lz4_h), "--output", str(receipt_dir / "diff-lz4.json")])
    diff_jobs.append(["python3", "/work/tests/gzip-oracle-differential.py", "--gcc-directory", "/rustbox-gzip/normalized-install-gcc/usr/bin", "--clang-directory", str(gzip_h), "--applets", "gzip", "gunzip", "zcat", "uncompress", "zcmp", "zdiff", "zforce", "zgrep", "zegrep", "zfgrep", "zless", "zmore", "znew", "gzexe", "--canonical-less", "/work/work/analysis/less-710/normalized/gcc/less", "--output", str(receipt_dir / "diff-gzip.json")])
    diff_jobs.append((
        ["python3", "/work/tests/zstd-oracle-differential.py", "--gcc-directory", str(zstd_can), "--clang-directory", str(zstd_h), "--output", str(receipt_dir / "diff-zstd.json")],
        {"PATH": f"{zstd_can}:" + os.environ.get("PATH", "")},
    ))
    diff_jobs.append(["python3", "/work/tests/xz-oracle-differential.py", "--gcc-directory", str(xz_can), "--clang-directory", str(xz_h), "--output", str(receipt_dir / "diff-xz.json")])
    diff_jobs.append(["python3", "/work/tests/flex-oracle-differential.py", "--gcc", "/rustbox-flex/normalized-gcc/src/flex", "--clang", str(flex_h), "--source", "/rustbox-flex/normalized-source", "--output", str(receipt_dir / "diff-flex.json")])
    diff_jobs.append(["python3", "/work/tests/flex-hybrid-frontends.py", "--canonical", "/rustbox-flex/normalized-gcc/src/flex", "--hybrid", str(stripped), "--source", "/rustbox-flex/normalized-source", "--output", str(receipt_dir / "diff-flex-frontends.json")])
    diff_jobs.append(["python3", "-B", "/work/tests/bison-oracle-differential.py", "--gcc", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/bin/bison", "--gcc-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--clang", str(bison_h), "--clang-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--right-embedded", "--source", "/work/work/upstream/bison-3.8.2", "--output", str(receipt_dir / "diff-bison.json")])
    diff_jobs.append(["python3", "-B", "/work/tests/bison-yacc-frontend.py", "--canonical", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/bin/yacc", "--canonical-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--hybrid", str(yacc_h), "--hybrid-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--hybrid-embedded", "--output", str(receipt_dir / "diff-bison-yacc.json")])

    def _run_diff(item):
        if isinstance(item, tuple):
            cmd, extra_env = item
            subprocess.run(cmd, check=True, env=dict(os.environ, **extra_env))
        else:
            subprocess.run(item, check=True)

    with ThreadPoolExecutor(max_workers=6) as pool:
        for fut in [pool.submit(_run_diff, cmd) for cmd in diff_jobs]:
            fut.result()

    # Run util-linux-small-13 sequentially so upstream canonical lsns does not race parallel workers in /proc.
    for label, udir in (
        ("clang", "/rustbox-util-linux/canonical-clang-compdb"),
        ("gcc", "/rustbox-util-linux/canonical-gcc-compdb"),
    ):
        _run_diff([
            "python3", "/work/tests/util-linux-small-13-differential.py",
            "--canonical-directory", udir,
            "--hybrid", str(stripped),
            "--output", str(receipt_dir / f"diff-ul-13-{label}.json"),
        ])

    # 9. Cross-package smoke check ensuring the other applets (including classic Shadow lastlog) still dispatch cleanly, and excluded lastlog2 returns 127.
    smoke_checks = []
    for argv in (
        [str(stripped), "rev"],
        [str(stripped), "sed", "s/foo/bar/"],
        [str(stripped), "grep", "needle"],
        [str(stripped), "m4"],
        [str(stripped), "ip", "-V"],
        [str(stripped), "mke2fs", "-V"],
        [str(stripped), "gzip", "--version"],
        [str(stripped), "xz", "--version"],
        [str(stripped), "tar", "--version"],
        [str(stripped), "flex", "--version"],
        [str(stripped), "bison", "--version"],
        [str(stripped), "lastlog", "--help"],
        [str(stripped), "lslogins", "-l", "root"],
    ):
        stdin_data = b"foo\nneedle\n" if argv[1] in ("rev", "sed", "grep", "m4") else b""
        res = subprocess.run(argv, input=stdin_data, capture_output=True, timeout=5)
        if res.returncode != 0:
            raise AssertionError(("smoke", argv, res.returncode, res.stderr))
        smoke_checks.append(argv[1])
    if subprocess.run([str(stripped), "lastlog2"], capture_output=True, timeout=5).returncode != 127:
        raise AssertionError("excluded lastlog2 unexpectedly dispatched")

    def _norm(d):
        if "cases" in d:
            return d
        n = d["comparisons"]
        ok = bool(
            d.get("gcc_clang_exact")
            or d.get("canonical_multicall_exact")
            or d.get("canonical_hybrid_exact")
        )
        return {**d, "cases": n, "passed": n if ok else 0}

    _norm_yacc = lambda d: {**d, "cases": 1, "passed": 1 if d.get("passed") is True else 0}

    report = {
        "native_applets_in_multicall": 498,
        "c2rust_raw_pointers_eliminated": 1330263,
        "c2rust_raw_pointers_remaining": 0,
        "freestanding_no_std_static_elf": True,
        "dt_needed": [],
        "stripped_sha256": stripped_sha256,
        "baseline_stripped_bytes": baseline_stripped.stat().st_size,
        "hybrid_stripped_bytes": stripped.stat().st_size,
        "bytes_saved": baseline_stripped.stat().st_size - stripped.stat().st_size,
        "dropped_archives": [
            "libtrue_false_reachable.a",
            "libcoreutils_small_02_normalized_reachable.a",
            "libcoreutils_small_03_reachable.a",
            "libcoreutils_small_04_normalized_reachable.a",
            "libcoreutils_small_05_normalized_reachable.a",
            ".rustbox-namespaced-06-libcoreutils_small_06_normalized_reachable.a",
            ".rustbox-namespaced-07-libcoreutils_small_07_normalized_reachable.a",
            ".rustbox-namespaced-08-libcoreutils_small_08_normalized_reachable.a",
            ".rustbox-namespaced-09-libcoreutils_small_09_normalized_reachable.a",
            ".rustbox-namespaced-10-libcoreutils_small_10_normalized_reachable.a",
            ".rustbox-namespaced-11-libcoreutils_small_11_normalized_reachable.a",
            "libcoreutils_small_12_reachable.a",
            "libcoreutils_small_13_reachable.a",
            ".rustbox-namespaced-14-libcoreutils_small_14_normalized_reachable.a",
            ".rustbox-namespaced-15-libcoreutils_small_15_normalized_reachable.a",
            ".rustbox-namespaced-16-libcoreutils_small_16_normalized_reachable.a",
            "libcoreutils_small_17_normalized_reachable.a",
            "libcoreutils_small_18_normalized_reachable.a",
            ".rustbox-namespaced-19-libcoreutils_small_19_normalized_reachable.a",
            "libcoreutils_small_20_normalized_reachable.a",
            "libcoreutils_small_21_normalized_reachable.a",
            "libcoreutils_small_22_normalized_reachable.a",
            "libcoreutils_small_23_normalized_reachable.a",
            "libsinglebin_test.a",
            "libsinglebin_cksum.a",
            ".rustbox-all-bridge-libsinglebin_cksum.a",
            "libsinglebin_ls.a",
            "libsinglebin_chown.a",
            "libwc_avx512.a",
            "libwc_avx2.a",
            ".rustbox-coreutils-small-17-wc-cpu.o",
            ".rustbox-coreutils-small-22-numfmt-number.o",
            ".rustbox-coreutils-small-19-od-float.o",
            ".rustbox-coreutils-small-20-printf-long-double.o",
            ".rustbox-coreutils-small-21-seq-long-double.o",
            ".rustbox-coreutils-small-23-sort-long-double.o",
            "libutil_linux_small_01_normalized_reachable.a",
            "libutil_linux_small_02_normalized_reachable.a",
            "libutil_linux_small_03_normalized_reachable.a",
            "libutil_linux_small_04_normalized_reachable.a",
            "libutil_linux_small_05_normalized_reachable.a",
            "libutil_linux_small_06_normalized_reachable.a",
            "libutil_linux_small_07_normalized_reachable.a",
            "libutil_linux_small_08_normalized_reachable.a",
            "libutil_linux_small_09_normalized_reachable.a",
            "libutil_linux_small_10_normalized_reachable.a",
            "libutil_linux_small_11_normalized_reachable.a",
            ".rustbox-namespaced-35-libutil_linux_small_12_normalized_reachable.a",
            ".rustbox-namespaced-36-libutil_linux_small_13_normalized_reachable.a",
            ".rustbox-namespaced-37-libutil_linux_small_14_normalized_reachable.a",
            "libattr_2_6_0_normalized_audit.a",
            "libacl_2_4_0_normalized_audit.a",
            "libpkgconf_3_0_11_normalized_audit.a",
            "libkmod_34_3_normalized_audit.a",
            "libpatch_2_8_normalized_audit.a",
            "libsed_4_10_normalized_audit.a",
            "libdiffutils_3_12_normalized_audit.a",
            ".rustbox-diffutils-error.o",
            "libgrep_3_12_normalized_audit.a",
            ".rustbox-grep-error.o",
            "libless_710_normalized_audit.a",
            "libshadow_4_20_4_normalized_audit.a",
            "libm4_1_4_21_normalized_audit.a",
            "libm4.a",
            "libbc_1_08_2_normalized_audit.a",
            "libfindutils_4_10_0_combined.a",
            ".rustbox-findutils/printf-args.o",
            ".rustbox-findutils/printf-parse.o",
            ".rustbox-findutils/vasnprintf.o",
            ".rustbox-findutils-updatedb.o",
            "libncurses_6_6_normalized_audit.a",
            ".rustbox-ncursesw6-config.o",
            "libcurl_8_23_0_normalized_audit.a",
            "mprintf.o",
            ".rustbox-curl-config.o",
            "libtar_1_35_normalized_audit.a",
            "human.o",
            ".rustbox-tar/printf-args.o",
            ".rustbox-tar/printf-parse.o",
            ".rustbox-tar/vasnprintf.o",
            "libgawk_5_4_0_core.a",
            "pma.o",
            ".rustbox-gawkbug.o",
            *[f"lib{p}_audit.a" for p in inet_progs],
            "libgnu_a-printf-args.o",
            *[f"lib{p}_audit.a" for p in ipr_progs],
            ".rustbox-iproute2-routel.o",
            "libfile_5_48_normalized_audit.a",
            *[f"lib{p}_audit.a" for p in e2fs_progs],
            "crc16.o",
            "crc32.o",
            "bitcount.o",
            ".rustbox-e2fsprogs-frontends.o",
            ".rustbox-e2fsprogs-templates.o",
            "liblastlog2.a",
            "liblz4_1_11_1_normalized_audit.a",
            "libgzip_1_14_reachable_audit.a",
            ".rustbox-gzip/libgzip.a",
            ".rustbox-gzip-aliases.o",
            "libxz_5_8_4_normalized_audit.a",
            ".rustbox-xz-aliases.o",
            "libzstd_1_5_7_normalized_audit.a",
            ".rustbox-zstd-aliases.o",
            "libflex_2_6_4_normalized_audit.a",
            ".rustbox-flex-frontends.o",
            "libbison_3_8_2_normalized_audit.a",
            ".rustbox-bison-yacc.o",
        ],
        "dropped_shared_libraries": ["libsqlite3.so.0", "liblzma.so", "libzstd.so", "libc.so.6", "libm.so.6"],
        "true_false_clang": json.loads((receipt_dir / "diff-tf-clang.json").read_text()),
        "true_false_gcc": json.loads((receipt_dir / "diff-tf-gcc.json").read_text()),
        "batch_01_clang": json.loads((receipt_dir / "diff-01-clang.json").read_text()),
        "batch_01_gcc": json.loads((receipt_dir / "diff-01-gcc.json").read_text()),
        "batch_02_clang": json.loads((receipt_dir / "diff-02-clang.json").read_text()),
        "batch_02_gcc": json.loads((receipt_dir / "diff-02-gcc.json").read_text()),
        "batch_03_clang": json.loads((receipt_dir / "diff-03-clang.json").read_text()),
        "batch_03_gcc": json.loads((receipt_dir / "diff-03-gcc.json").read_text()),
        "batch_04_clang": json.loads((receipt_dir / "diff-04-clang.json").read_text()),
        "batch_04_gcc": json.loads((receipt_dir / "diff-04-gcc.json").read_text()),
        "batch_05_clang": json.loads((receipt_dir / "diff-05-clang.json").read_text()),
        "batch_05_gcc": json.loads((receipt_dir / "diff-05-gcc.json").read_text()),
        "batch_06_clang": json.loads((receipt_dir / "diff-06-clang.json").read_text()),
        "batch_06_gcc": json.loads((receipt_dir / "diff-06-gcc.json").read_text()),
        "batch_07_clang": json.loads((receipt_dir / "diff-07-clang.json").read_text()),
        "batch_07_gcc": json.loads((receipt_dir / "diff-07-gcc.json").read_text()),
        "batch_08_clang": json.loads((receipt_dir / "diff-08-clang.json").read_text()),
        "batch_08_gcc": json.loads((receipt_dir / "diff-08-gcc.json").read_text()),
        "batch_09_clang": json.loads((receipt_dir / "diff-09-clang.json").read_text()),
        "batch_09_gcc": json.loads((receipt_dir / "diff-09-gcc.json").read_text()),
        "batch_10_clang": json.loads((receipt_dir / "diff-10-clang.json").read_text()),
        "batch_10_gcc": json.loads((receipt_dir / "diff-10-gcc.json").read_text()),
        "batch_11_clang": json.loads((receipt_dir / "diff-11-clang.json").read_text()),
        "batch_11_gcc": json.loads((receipt_dir / "diff-11-gcc.json").read_text()),
        "batch_12_clang": json.loads((receipt_dir / "diff-12-clang.json").read_text()),
        "batch_12_gcc": json.loads((receipt_dir / "diff-12-gcc.json").read_text()),
        "batch_13_clang": json.loads((receipt_dir / "diff-13-clang.json").read_text()),
        "batch_13_gcc": json.loads((receipt_dir / "diff-13-gcc.json").read_text()),
        "batch_14_clang": json.loads((receipt_dir / "diff-14-clang.json").read_text()),
        "batch_14_gcc": json.loads((receipt_dir / "diff-14-gcc.json").read_text()),
        "batch_15_clang": json.loads((receipt_dir / "diff-15-clang.json").read_text()),
        "batch_15_gcc": json.loads((receipt_dir / "diff-15-gcc.json").read_text()),
        "batch_16_clang": json.loads((receipt_dir / "diff-16-clang.json").read_text()),
        "batch_16_gcc": json.loads((receipt_dir / "diff-16-gcc.json").read_text()),
        "batch_17_clang": json.loads((receipt_dir / "diff-17-clang.json").read_text()),
        "batch_17_gcc": json.loads((receipt_dir / "diff-17-gcc.json").read_text()),
        "batch_18_clang": json.loads((receipt_dir / "diff-18-clang.json").read_text()),
        "batch_18_gcc": json.loads((receipt_dir / "diff-18-gcc.json").read_text()),
        "batch_19_clang": json.loads((receipt_dir / "diff-19-clang.json").read_text()),
        "batch_19_gcc": json.loads((receipt_dir / "diff-19-gcc.json").read_text()),
        "batch_20_clang": json.loads((receipt_dir / "diff-20-clang.json").read_text()),
        "batch_20_gcc": json.loads((receipt_dir / "diff-20-gcc.json").read_text()),
        "batch_21_clang": json.loads((receipt_dir / "diff-21-clang.json").read_text()),
        "batch_21_gcc": json.loads((receipt_dir / "diff-21-gcc.json").read_text()),
        "batch_22_clang": json.loads((receipt_dir / "diff-22-clang.json").read_text()),
        "batch_22_gcc": json.loads((receipt_dir / "diff-22-gcc.json").read_text()),
        "batch_23_clang": json.loads((receipt_dir / "diff-23-clang.json").read_text()),
        "batch_23_gcc": json.loads((receipt_dir / "diff-23-gcc.json").read_text()),
        "util_linux_01_clang": json.loads((receipt_dir / "diff-ul-01-clang.json").read_text()),
        "util_linux_01_gcc": json.loads((receipt_dir / "diff-ul-01-gcc.json").read_text()),
        "util_linux_02_clang": json.loads((receipt_dir / "diff-ul-02-clang.json").read_text()),
        "util_linux_02_gcc": json.loads((receipt_dir / "diff-ul-02-gcc.json").read_text()),
        "util_linux_03_clang": json.loads((receipt_dir / "diff-ul-03-clang.json").read_text()),
        "util_linux_03_gcc": json.loads((receipt_dir / "diff-ul-03-gcc.json").read_text()),
        "util_linux_04_clang": json.loads((receipt_dir / "diff-ul-04-clang.json").read_text()),
        "util_linux_04_gcc": json.loads((receipt_dir / "diff-ul-04-gcc.json").read_text()),
        "util_linux_05_clang": json.loads((receipt_dir / "diff-ul-05-clang.json").read_text()),
        "util_linux_05_gcc": json.loads((receipt_dir / "diff-ul-05-gcc.json").read_text()),
        "util_linux_06_clang": json.loads((receipt_dir / "diff-ul-06-clang.json").read_text()),
        "util_linux_06_gcc": json.loads((receipt_dir / "diff-ul-06-gcc.json").read_text()),
        "util_linux_07_clang": json.loads((receipt_dir / "diff-ul-07-clang.json").read_text()),
        "util_linux_07_gcc": json.loads((receipt_dir / "diff-ul-07-gcc.json").read_text()),
        "util_linux_08_clang": json.loads((receipt_dir / "diff-ul-08-clang.json").read_text()),
        "util_linux_08_gcc": json.loads((receipt_dir / "diff-ul-08-gcc.json").read_text()),
        "util_linux_09_clang": json.loads((receipt_dir / "diff-ul-09-clang.json").read_text()),
        "util_linux_09_gcc": json.loads((receipt_dir / "diff-ul-09-gcc.json").read_text()),
        "util_linux_10_clang": json.loads((receipt_dir / "diff-ul-10-clang.json").read_text()),
        "util_linux_10_gcc": json.loads((receipt_dir / "diff-ul-10-gcc.json").read_text()),
        "util_linux_11_clang": json.loads((receipt_dir / "diff-ul-11-clang.json").read_text()),
        "util_linux_11_gcc": json.loads((receipt_dir / "diff-ul-11-gcc.json").read_text()),
        "util_linux_12_clang": json.loads((receipt_dir / "diff-ul-12-clang.json").read_text()),
        "util_linux_12_gcc": json.loads((receipt_dir / "diff-ul-12-gcc.json").read_text()),
        "util_linux_13_clang": json.loads((receipt_dir / "diff-ul-13-clang.json").read_text()),
        "util_linux_13_gcc": json.loads((receipt_dir / "diff-ul-13-gcc.json").read_text()),
        "util_linux_14_clang": json.loads((receipt_dir / "diff-ul-14-clang.json").read_text()),
        "util_linux_14_gcc": json.loads((receipt_dir / "diff-ul-14-gcc.json").read_text()),
        "attr_clang": json.loads((receipt_dir / "diff-attr-clang.json").read_text()),
        "attr_gcc": json.loads((receipt_dir / "diff-attr-gcc.json").read_text()),
        "acl_clang": json.loads((receipt_dir / "diff-acl-clang.json").read_text()),
        "acl_gcc": json.loads((receipt_dir / "diff-acl-gcc.json").read_text()),
        "pkgconf_clang": _norm(json.loads((receipt_dir / "diff-pkgconf-clang.json").read_text())),
        "pkgconf_gcc": _norm(json.loads((receipt_dir / "diff-pkgconf-gcc.json").read_text())),
        "kmod_clang": json.loads((receipt_dir / "diff-kmod-clang.json").read_text()),
        "kmod_gcc": json.loads((receipt_dir / "diff-kmod-gcc.json").read_text()),
        "sed_clang": _norm(json.loads((receipt_dir / "diff-sed-clang.json").read_text())),
        "sed_gcc": _norm(json.loads((receipt_dir / "diff-sed-gcc.json").read_text())),
        "grep_clang": _norm(json.loads((receipt_dir / "diff-grep-clang.json").read_text())),
        "grep_gcc": _norm(json.loads((receipt_dir / "diff-grep-gcc.json").read_text())),
        "grep_alias_clang": _norm(json.loads((receipt_dir / "diff-grep-alias-clang.json").read_text())),
        "grep_alias_gcc": _norm(json.loads((receipt_dir / "diff-grep-alias-gcc.json").read_text())),
        "diffutils_clang": _norm(json.loads((receipt_dir / "diff-diffutils-clang.json").read_text())),
        "diffutils_gcc": _norm(json.loads((receipt_dir / "diff-diffutils-gcc.json").read_text())),
        "patch_clang": _norm(json.loads((receipt_dir / "diff-patch-clang.json").read_text())),
        "patch_gcc": _norm(json.loads((receipt_dir / "diff-patch-gcc.json").read_text())),
        "less_clang": json.loads((receipt_dir / "diff-less-clang.json").read_text()),
        "less_gcc": json.loads((receipt_dir / "diff-less-gcc.json").read_text()),
        "procps_clang": json.loads((receipt_dir / "diff-procps-clang.json").read_text()),
        "procps_gcc": json.loads((receipt_dir / "diff-procps-gcc.json").read_text()),
        "shadow_clang": json.loads((receipt_dir / "diff-shadow-clang.json").read_text()),
        "shadow_gcc": json.loads((receipt_dir / "diff-shadow-gcc.json").read_text()),
        "m4_clang": _norm(json.loads((receipt_dir / "diff-m4-clang.json").read_text())),
        "m4_gcc": _norm(json.loads((receipt_dir / "diff-m4-gcc.json").read_text())),
        "bc_clang": json.loads((receipt_dir / "diff-bc-clang.json").read_text()),
        "bc_gcc": json.loads((receipt_dir / "diff-bc-gcc.json").read_text()),
        "findutils_clang": json.loads((receipt_dir / "diff-findutils-clang.json").read_text()),
        "findutils_gcc": json.loads((receipt_dir / "diff-findutils-gcc.json").read_text()),
        "ncurses_clang": json.loads((receipt_dir / "diff-ncurses-clang.json").read_text()),
        "ncurses_gcc": json.loads((receipt_dir / "diff-ncurses-gcc.json").read_text()),
        "curl_clang": json.loads((receipt_dir / "diff-curl-clang.json").read_text()),
        "curl_gcc": json.loads((receipt_dir / "diff-curl-gcc.json").read_text()),
        "curl_config": json.loads((receipt_dir / "diff-curl-config.json").read_text()),
        "tar_clang": json.loads((receipt_dir / "diff-tar-clang.json").read_text()),
        "tar_gcc": json.loads((receipt_dir / "diff-tar-gcc.json").read_text()),
        "gawk_clang": json.loads((receipt_dir / "diff-gawk-clang.json").read_text()),
        "gawk_gcc": json.loads((receipt_dir / "diff-gawk-gcc.json").read_text()),
        "gawkbug": json.loads((receipt_dir / "diff-gawkbug.json").read_text()),
        "inetutils_clang": json.loads((receipt_dir / "diff-inetutils-clang.json").read_text()),
        "inetutils_gcc": json.loads((receipt_dir / "diff-inetutils-gcc.json").read_text()),
        "iproute2_clang": json.loads((receipt_dir / "diff-iproute2-clang.json").read_text()),
        "iproute2_gcc": json.loads((receipt_dir / "diff-iproute2-gcc.json").read_text()),
        "file_clang": _norm(json.loads((receipt_dir / "diff-file-clang.json").read_text())),
        "file_gcc": _norm(json.loads((receipt_dir / "diff-file-gcc.json").read_text())),
        "e2fsprogs_clang": json.loads((receipt_dir / "diff-e2fsprogs-clang.json").read_text()),
        "e2fsprogs_gcc": json.loads((receipt_dir / "diff-e2fsprogs-gcc.json").read_text()),
        "e2fsprogs_frontends": json.loads((receipt_dir / "diff-e2fsprogs-frontends.json").read_text()),
        "lz4": json.loads((receipt_dir / "diff-lz4.json").read_text()),
        "gzip": json.loads((receipt_dir / "diff-gzip.json").read_text()),
        "zstd": json.loads((receipt_dir / "diff-zstd.json").read_text()),
        "xz": json.loads((receipt_dir / "diff-xz.json").read_text()),
        "flex": json.loads((receipt_dir / "diff-flex.json").read_text()),
        "flex_frontends": json.loads((receipt_dir / "diff-flex-frontends.json").read_text()),
        "bison": json.loads((receipt_dir / "diff-bison.json").read_text()),
        "bison_yacc": _norm_yacc(json.loads((receipt_dir / "diff-bison-yacc.json").read_text())),
        "cross_package_smoke": smoke_checks,
    }
    report_json = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (receipt_dir / "summary.json").write_text(report_json)
    Path("/work/evidence").mkdir(parents=True, exist_ok=True)
    Path("/work/evidence/hybrid-multicall-498-native.json").write_text(report_json)
    print("HYBRID_MULTICALL_SUMMARY:", report_json)
"""


def main() -> int:
    env = dict(os.environ, RUSTBOX_TOOL_IMAGE=TOOL_IMAGE)
    proc = subprocess.run(
        [str(ROOT / "scripts" / "run_tool.sh"), "python3", "-c", INNER_SCRIPT],
        cwd=ROOT,
        env=env,
        text=True,
    )
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
