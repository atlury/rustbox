#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Link and verify the 498-applet hybrid multicall binary with 366 pointer-free native applets."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL_IMAGE = os.environ.get("RUSTBOX_TOOL_IMAGE", "rustbox-e2fsprogs:2026-11-24")

INNER_SCRIPT = r"""
import json, os, shutil, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

build = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
receipt_dir = Path("/work/work/tmp/hybrid-multicall")
receipt_dir.mkdir(parents=True, exist_ok=True)
for stale in ("rustbox", "rustbox.stripped"):
    (receipt_dir / stale).unlink(missing_ok=True)

# 1. Build rustbox-multicall-abi staticlib using matching panic=unwind / lto=false sysroot profile.
subprocess.run(
    ["cargo", "build", "--profile", "multicall-abi", "--offline",
     "-p", "rustbox-multicall-abi", "--target-dir", "/work/target/abi-target"],
    cwd="/work",
    check=True,
)
abi_src = Path("/work/target/abi-target/multicall-abi/librustbox_multicall_abi.a")
if not abi_src.is_file():
    raise RuntimeError(f"missing {abi_src}")

# 2. Extract link map inputs from the 499-applet baseline.
production = build / "src/rustbox"
loads = [
    line[5:]
    for line in production.with_suffix(".map").read_text().splitlines()
    if line.startswith("LOAD ")
]
first = loads.index(str(build / "src/.rustbox-dispatch.o"))
last = next(i for i in range(first, len(loads)) if loads[i].endswith("/libgcc.a"))

true_false_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/true-false-stable/target/release/libtrue_false_reachable.a"
small01_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-01-stable/target/release/libcoreutils_small_01_reachable.a"
small02_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-02-stable/target/release/libcoreutils_small_02_normalized_reachable.a"
small03_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-03-stable/target/release/libcoreutils_small_03_reachable.a"
small04_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-04-stable/target/release/libcoreutils_small_04_normalized_reachable.a"
small05_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-05-stable/target/release/libcoreutils_small_05_normalized_reachable.a"
small06_path = str(build / "src/.rustbox-namespaced-06-libcoreutils_small_06_normalized_reachable.a")
small07_path = str(build / "src/.rustbox-namespaced-07-libcoreutils_small_07_normalized_reachable.a")
small08_path = str(build / "src/.rustbox-namespaced-08-libcoreutils_small_08_normalized_reachable.a")
small09_path = str(build / "src/.rustbox-namespaced-09-libcoreutils_small_09_normalized_reachable.a")
small10_path = str(build / "src/.rustbox-namespaced-10-libcoreutils_small_10_normalized_reachable.a")
small11_path = str(build / "src/.rustbox-namespaced-11-libcoreutils_small_11_normalized_reachable.a")
small12_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-12-stable/target/release/libcoreutils_small_12_reachable.a"
small13_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-13-stable/target/release/libcoreutils_small_13_reachable.a"
small14_path = str(build / "src/.rustbox-namespaced-14-libcoreutils_small_14_normalized_reachable.a")
small15_path = str(build / "src/.rustbox-namespaced-15-libcoreutils_small_15_normalized_reachable.a")
small16_path = str(build / "src/.rustbox-namespaced-16-libcoreutils_small_16_normalized_reachable.a")
small17_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-17-stable/target/release/libcoreutils_small_17_normalized_reachable.a"
small18_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-18-stable/target/release/libcoreutils_small_18_normalized_reachable.a"
small19_path = str(build / "src/.rustbox-namespaced-19-libcoreutils_small_19_normalized_reachable.a")
small20_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-20-stable/target/release/libcoreutils_small_20_normalized_reachable.a"
small21_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-21-stable/target/release/libcoreutils_small_21_normalized_reachable.a"
small22_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-22-stable/target/release/libcoreutils_small_22_normalized_reachable.a"
small23_path = "/work/work/analysis/coreutils-9.12/translations/c2rust-0.22.1/coreutils-small-23-stable/target/release/libcoreutils_small_23_normalized_reachable.a"
singlebin_test_path = "src/libsinglebin_test.a"
singlebin_cksum_path = "src/libsinglebin_cksum.a"
cksum_bridge_path = str(build / "src/.rustbox-all-bridge-libsinglebin_cksum.a")
singlebin_ls_path = "src/libsinglebin_ls.a"
singlebin_chown_path = "src/libsinglebin_chown.a"
wc_avx512_path = "src/libwc_avx512.a"
wc_avx2_path = "src/libwc_avx2.a"
wc_cpu_obj_path = str(build / "src/.rustbox-coreutils-small-17-wc-cpu.o")
numfmt_obj_path = str(build / "src/.rustbox-coreutils-small-22-numfmt-number.o")
od_float_obj_path = str(build / "src/.rustbox-coreutils-small-19-od-float.o")
printf_ld_obj_path = str(build / "src/.rustbox-coreutils-small-20-printf-long-double.o")
seq_ld_obj_path = str(build / "src/.rustbox-coreutils-small-21-seq-long-double.o")
sort_ld_obj_path = str(build / "src/.rustbox-coreutils-small-23-sort-long-double.o")
ul_small01_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-01-stable/target/release/libutil_linux_small_01_normalized_reachable.a"
ul_small02_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-02-stable/target/release/libutil_linux_small_02_normalized_reachable.a"
ul_small03_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-03-stable/target/release/libutil_linux_small_03_normalized_reachable.a"
ul_small04_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-04-stable/target/release/libutil_linux_small_04_normalized_reachable.a"
ul_small05_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-05-stable/target/release/libutil_linux_small_05_normalized_reachable.a"
ul_small06_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-06-stable/target/release/libutil_linux_small_06_normalized_reachable.a"
ul_small07_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-07-stable/target/release/libutil_linux_small_07_normalized_reachable.a"
ul_small08_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-08-stable/target/release/libutil_linux_small_08_normalized_reachable.a"
ul_small09_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-09-stable/target/release/libutil_linux_small_09_normalized_reachable.a"
ul_small10_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-10-stable/target/release/libutil_linux_small_10_normalized_reachable.a"
ul_small11_path = "/work/work/analysis/util-linux-2.42.4/translations/c2rust-0.22.1/util-linux-small-11-stable/target/release/libutil_linux_small_11_normalized_reachable.a"
ul_small12_path = str(build / "src/.rustbox-namespaced-35-libutil_linux_small_12_normalized_reachable.a")
ul_small13_path = str(build / "src/.rustbox-namespaced-36-libutil_linux_small_13_normalized_reachable.a")
ul_small14_path = str(build / "src/.rustbox-namespaced-37-libutil_linux_small_14_normalized_reachable.a")
attr_path = str(build / "src/.rustbox-attr/libattr_2_6_0_normalized_audit.a")
acl_path = str(build / "src/.rustbox-acl/libacl_2_4_0_normalized_audit.a")
pkgconf_path = "/work/work/analysis/pkgconf-3.0.11/translations/c2rust-0.22.1/pkgconf-3.0.11-stable/target/release/libpkgconf_3_0_11_normalized_audit.a"
kmod_path = str(build / "src/.rustbox-kmod/libkmod_34_3_normalized_audit.a")
dispatch_obj_path = str(build / "src/.rustbox-dispatch.o")
liblastlog2_path = "/rustbox-util-linux/canonical-clang-compdb/.libs/liblastlog2.a"
libsqlite3_path = "/lib/x86_64-linux-gnu/libsqlite3.so"
sed_vol_path = str(build / "src/.rustbox-sed/libsed_4_10_normalized_audit.a")
patch_path = str(build / "src/.rustbox-patch/libpatch_2_8_normalized_audit.a")
diffutils_path = str(build / "src/.rustbox-diffutils/libdiffutils_3_12_normalized_audit.a")
diffutils_err_path = str(build / "src/.rustbox-diffutils-error.o")
grep_path = str(build / "src/.rustbox-grep/libgrep_3_12_normalized_audit.a")
grep_err_path = str(build / "src/.rustbox-grep-error.o")
less_path = str(build / "src/.rustbox-less/libless_710_normalized_audit.a")
procps_path = str(build / "src/.rustbox-procps/libprocps_ng_4_0_7_normalized_audit.a")
shadow_path = str(build / "src/.rustbox-shadow/libshadow_4_20_4_normalized_audit.a")
m4_audit_path = str(build / "src/.rustbox-m4-support/libm4_1_4_21_normalized_audit.a")
m4_gnulib_path = str(build / "src/.rustbox-m4-support/libm4.a")
bc_path = str(build / "src/.rustbox-bc/libbc_1_08_2_normalized_audit.a")
findutils_path = str(build / "src/.rustbox-findutils/libfindutils_4_10_0_combined.a")
findutils_pargs_path = str(build / "src/.rustbox-findutils/printf-args.o")
findutils_pparse_path = str(build / "src/.rustbox-findutils/printf-parse.o")
findutils_vasn_path = str(build / "src/.rustbox-findutils/vasnprintf.o")
findutils_updatedb_path = str(build / "src/.rustbox-findutils-updatedb.o")
ncurses_path = str(build / "src/.rustbox-ncurses/libncurses_6_6_normalized_audit.a")
ncurses_cfg_path = str(build / "src/.rustbox-ncursesw6-config.o")
curl_audit_path = str(build / "src/.rustbox-curl/libcurl_8_23_0_normalized_audit.a")
curl_mprintf_path = str(build / "src/.rustbox-curl/mprintf.o")
curl_config_obj_path = str(build / "src/.rustbox-curl-config.o")
tar_audit_path = str(build / "src/.rustbox-tar/libtar_1_35_normalized_audit.a")
tar_human_path = str(build / "src/.rustbox-tar/human.o")
tar_pargs_path = str(build / "src/.rustbox-tar/printf-args.o")
tar_pparse_path = str(build / "src/.rustbox-tar/printf-parse.o")
tar_vasn_path = str(build / "src/.rustbox-tar/vasnprintf.o")
gawk_audit_path = str(build / "src/.rustbox-gawk/libgawk_5_4_0_core.a")
gawk_pma_path = "/work/build/gawk-5.4.0-hybrid/c-residue/pma.o"
gawkbug_obj_path = str(build / "src/.rustbox-gawkbug.o")
inet_progs = [
    "dnsdomainname", "ftp", "ftpd", "hostname", "ifconfig", "inetd", "logger",
    "ping", "ping6", "rcp", "rexec", "rexecd", "rlogin", "rlogind", "rsh", "rshd",
    "syslogd", "talk", "talkd", "telnet", "telnetd", "tftp", "tftpd",
    "traceroute", "uucpd", "whois",
]
inet_archive_paths = {
    str(build / f"src/.rustbox-inetutils/{p}/lib{p}_audit.a") for p in inet_progs
}
inet_telnet_pargs_path = str(build / "src/.rustbox-inetutils/telnet/libgnu_a-printf-args.o")
ipr_progs = [
    "arpd", "bridge", "dcb", "devlink", "dpll", "genl", "ifstat", "ip", "lnstat",
    "netshaper", "nstat", "rdma", "rtacct", "rtmon", "ss", "tc", "tipc", "vdpa",
]
ipr_archive_paths = {
    str(build / f"src/.rustbox-iproute2/{p}/lib{p}_audit.a") for p in ipr_progs
}
ipr_routel_path = str(build / "src/.rustbox-iproute2-routel.o")
file_audit_path = str(build / "src/.rustbox-file/libfile_5_48_normalized_audit.a")
e2fs_progs = [
    "badblocks", "chattr", "debugfs", "dumpe2fs", "e2freefrag", "e2fsck",
    "e2image", "e2initrd_helper", "e2undo", "e4crypt", "e4defrag", "filefrag",
    "fsck", "fuse2fs", "logsave", "lsattr", "mke2fs", "mklost_found",
    "resize2fs", "tune2fs",
]
e2fs_archive_paths = {
    str(build / f"src/.rustbox-e2fsprogs/{p}/lib{p}_audit.a") for p in e2fs_progs
}
e2fs_shared_paths = {
    f"/work/work/analysis/e2fsprogs-1.47.4/program-translations/rustbox-e2fsprogs-shared/{obj}"
    for obj in ("crc16.o", "crc32.o", "bitcount.o")
}
e2fs_frontends_path = str(build / "src/.rustbox-e2fsprogs-frontends.o")
e2fs_templates_path = str(build / "src/.rustbox-e2fsprogs-templates.o")
lz4_audit_path = str(build / "src/.rustbox-lz4/liblz4_1_11_1_normalized_audit.a")
gzip_audit_path = str(build / "src/.rustbox-gzip/libgzip_1_14_reachable_audit.a")
gzip_gnulib_path = str(build / "src/.rustbox-gzip/libgzip.a")
gzip_aliases_path = str(build / "src/.rustbox-gzip-aliases.o")
xz_audit_path = str(build / "src/.rustbox-xz/libxz_5_8_4_normalized_audit.a")
xz_aliases_path = str(build / "src/.rustbox-xz-aliases.o")
zstd_audit_path = str(build / "src/.rustbox-zstd/libzstd_1_5_7_normalized_audit.a")
zstd_aliases_path = str(build / "src/.rustbox-zstd-aliases.o")
liblzma_path = "/lib/x86_64-linux-gnu/liblzma.so"
libzstd_path = "/lib/x86_64-linux-gnu/libzstd.so"

with tempfile.TemporaryDirectory(prefix="rustbox-hybrid-link-") as td:
    td_path = Path(td)
    os.chmod(td_path, 0o755)

    # 3. Slim copy of librustbox_multicall_abi.a keeping ONLY workspace crate objects.
    slim_abi = td_path / "librustbox_multicall_abi_slim.a"
    shutil.copy2(abi_src, slim_abi)
    abi_members = subprocess.run(
        ["ar", "t", str(slim_abi)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout.splitlines()
    keep_prefixes = (
        "rustbox_multicall_abi-",
        "rustbox_applets-",
        "rustbox_core-",
        "rustbox_sys-",
    )
    drop_abi = [m for m in abi_members if not m.startswith(keep_prefixes)]
    if drop_abi:
        subprocess.run(["ar", "d", str(slim_abi), *drop_abi], check=True)

    # 4. Runtime-only copy of libcoreutils_small_01_reachable.a (drops all c2rust batch-01 objects).
    rt_small01 = td_path / "libcoreutils_small_01_runtime_only.a"
    shutil.copy2(small01_path, rt_small01)
    s01_members = subprocess.run(
        ["ar", "t", str(rt_small01)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout.splitlines()
    drop_s01 = [m for m in s01_members if m.startswith("coreutils_small_01_reachable-")]
    if not drop_s01:
        raise RuntimeError("expected coreutils_small_01_reachable objects to remove")
    subprocess.run(["ar", "d", str(rt_small01), *drop_s01], check=True)

    # 4b. Runtime-only copy of libprocps_ng_4_0_7_normalized_audit.a (drops all 16 c2rust procps applet CGUs; keeps allocator shim + c2rust_bitfields needed by e2fsprogs).
    rt_procps = td_path / "libprocps_ng_runtime_only.a"
    shutil.copy2(procps_path, rt_procps)
    procps_members = subprocess.run(
        ["ar", "t", str(rt_procps)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout.splitlines()
    drop_procps = [
        m for m in procps_members
        if m.startswith("procps_ng_4_0_7_normalized_audit-")
        and ".procps_ng_4_0_7_normalized_audit." in m
    ]
    if not drop_procps:
        raise RuntimeError("expected procps_ng_4_0_7_normalized_audit objects to remove")
    subprocess.run(["ar", "d", str(rt_procps), *drop_procps], check=True)

    # 4c. Materialize clean rustbox-dispatch.o without excluded lastlog2 (no SQLite dependency).
    dispatch_lines = [
        ln for ln in (build / "src/.rustbox-dispatch.c").read_text().splitlines(keepends=True)
        if "rustbox_lastlog2_main" not in ln
    ]
    clean_dispatch_c = td_path / "rustbox-dispatch.c"
    clean_dispatch_o = td_path / "rustbox-dispatch.o"
    clean_dispatch_c.write_text("".join(dispatch_lines))
    subprocess.run(
        ["clang-18", "-O2", "-g", "-c", str(clean_dispatch_c), "-o", str(clean_dispatch_o)],
        cwd=build,
        check=True,
    )

    no_ll2_c = td_path / "no_ll2.c"
    no_ll2_o = td_path / "no_ll2.o"
    no_ll2_c.write_text(
        "struct ll2_context;\n"
        "struct ll2_context *ll2_new_context(const char *p) { (void)p; return 0; }\n"
        "void ll2_unref_context(struct ll2_context *c) { (void)c; }\n"
        "int ll2_read_entry(struct ll2_context *c, const char *u, long long *t, "
        "char **tty, char **rh, char **srv, char **err) {\n"
        "    (void)c; (void)u; (void)t; (void)tty; (void)rh; (void)srv; (void)err;\n"
        "    return -1;\n"
        "}\n"
    )
    subprocess.run(
        ["clang-18", "-O2", "-c", str(no_ll2_c), "-o", str(no_ll2_o)],
        cwd=build,
        check=True,
    )

    # 5. Rewrite LOAD inputs: drop true-false, small-02..23, and replaced bridges;
    # swap small-01 for slim_abi + runtime_only.
    inputs = []
    seen_small01 = 0
    dropped_true_false = 0
    dropped_small02 = 0
    dropped_small03 = 0
    dropped_small04 = 0
    dropped_small05 = 0
    dropped_small06 = 0
    dropped_small07 = 0
    dropped_small08 = 0
    dropped_small09 = 0
    dropped_small10 = 0
    dropped_small11 = 0
    dropped_small12 = 0
    dropped_small13 = 0
    dropped_small14 = 0
    dropped_small15 = 0
    dropped_small16 = 0
    dropped_small17 = 0
    dropped_small18 = 0
    dropped_small19 = 0
    dropped_small20 = 0
    dropped_small21 = 0
    dropped_small22 = 0
    dropped_small23 = 0
    dropped_singlebin_test = 0
    dropped_singlebin_cksum = 0
    dropped_cksum_bridge = 0
    dropped_singlebin_ls = 0
    dropped_singlebin_chown = 0
    dropped_wc_avx512 = 0
    dropped_wc_avx2 = 0
    dropped_wc_cpu_obj = 0
    dropped_numfmt_obj = 0
    dropped_od_float_obj = 0
    dropped_printf_ld_obj = 0
    dropped_seq_ld_obj = 0
    dropped_sort_ld_obj = 0
    dropped_ul_small01 = 0
    dropped_ul_small02 = 0
    dropped_ul_small03 = 0
    dropped_ul_small04 = 0
    dropped_ul_small05 = 0
    dropped_ul_small06 = 0
    dropped_ul_small07 = 0
    dropped_ul_small08 = 0
    dropped_ul_small09 = 0
    dropped_ul_small10 = 0
    dropped_ul_small11 = 0
    dropped_ul_small12 = 0
    dropped_ul_small13 = 0
    dropped_ul_small14 = 0
    dropped_attr = 0
    dropped_acl = 0
    dropped_pkgconf = 0
    dropped_kmod = 0
    dropped_sed = 0
    dropped_patch = 0
    dropped_diffutils = 0
    dropped_diffutils_err = 0
    dropped_grep = 0
    dropped_grep_err = 0
    dropped_less = 0
    dropped_shadow = 0
    dropped_m4_audit = 0
    dropped_m4_gnulib = 0
    dropped_bc = 0
    dropped_findutils = 0
    dropped_findutils_pargs = 0
    dropped_findutils_pparse = 0
    dropped_findutils_vasn = 0
    dropped_findutils_updatedb = 0
    dropped_ncurses = 0
    dropped_ncurses_cfg = 0
    dropped_curl_audit = 0
    dropped_curl_mprintf = 0
    dropped_curl_config = 0
    dropped_tar_audit = 0
    dropped_tar_human = 0
    dropped_tar_pargs = 0
    dropped_tar_pparse = 0
    dropped_tar_vasn = 0
    dropped_gawk_audit = 0
    dropped_gawk_pma = 0
    dropped_gawkbug = 0
    dropped_inet = set()
    dropped_inet_telnet_pargs = 0
    dropped_ipr = set()
    dropped_ipr_routel = 0
    dropped_file = 0
    dropped_e2fs = set()
    dropped_e2fs_shared = set()
    dropped_e2fs_frontends = 0
    dropped_e2fs_templates = 0
    dropped_lz4 = 0
    dropped_gzip_audit = 0
    dropped_gzip_gnulib = 0
    dropped_gzip_aliases = 0
    dropped_xz_audit = 0
    dropped_xz_aliases = 0
    dropped_zstd_audit = 0
    dropped_zstd_aliases = 0
    dropped_liblzma = 0
    dropped_libzstd = 0
    seen_procps = 0
    replaced_dispatch = 0
    dropped_liblastlog2 = 0
    dropped_libsqlite3 = 0
    for item in loads[first:last]:
        if ".so." in item:
            continue
        if item == "lib/libcoreutils.a":
            inputs.append("lib/.rustbox-libcoreutils.a")
        elif item == dispatch_obj_path:
            replaced_dispatch += 1
            inputs.append(str(clean_dispatch_o))
        elif item == sed_vol_path:
            dropped_sed += 1
            continue
        elif item == true_false_path:
            dropped_true_false += 1
            continue
        elif item == small02_path:
            dropped_small02 += 1
            continue
        elif item == small03_path:
            dropped_small03 += 1
            continue
        elif item == small04_path:
            dropped_small04 += 1
            continue
        elif item == small05_path:
            dropped_small05 += 1
            continue
        elif item == small06_path:
            dropped_small06 += 1
            continue
        elif item == small07_path:
            dropped_small07 += 1
            continue
        elif item == small08_path:
            dropped_small08 += 1
            continue
        elif item == small09_path:
            dropped_small09 += 1
            continue
        elif item == small10_path:
            dropped_small10 += 1
            continue
        elif item == small11_path:
            dropped_small11 += 1
            continue
        elif item == small12_path:
            dropped_small12 += 1
            continue
        elif item == small13_path:
            dropped_small13 += 1
            continue
        elif item == small14_path:
            dropped_small14 += 1
            continue
        elif item == small15_path:
            dropped_small15 += 1
            continue
        elif item == small16_path:
            dropped_small16 += 1
            continue
        elif item == small17_path:
            dropped_small17 += 1
            continue
        elif item == small18_path:
            dropped_small18 += 1
            continue
        elif item == small19_path:
            dropped_small19 += 1
            continue
        elif item == small20_path:
            dropped_small20 += 1
            continue
        elif item == small21_path:
            dropped_small21 += 1
            continue
        elif item == small22_path:
            dropped_small22 += 1
            continue
        elif item == small23_path:
            dropped_small23 += 1
            continue
        elif item == singlebin_test_path:
            dropped_singlebin_test += 1
            continue
        elif item == singlebin_cksum_path:
            dropped_singlebin_cksum += 1
            continue
        elif item == cksum_bridge_path:
            dropped_cksum_bridge += 1
            continue
        elif item == singlebin_ls_path:
            dropped_singlebin_ls += 1
            continue
        elif item == singlebin_chown_path:
            dropped_singlebin_chown += 1
            continue
        elif item == wc_avx512_path:
            dropped_wc_avx512 += 1
            continue
        elif item == wc_avx2_path:
            dropped_wc_avx2 += 1
            continue
        elif item == wc_cpu_obj_path:
            dropped_wc_cpu_obj += 1
            continue
        elif item == numfmt_obj_path:
            dropped_numfmt_obj += 1
            continue
        elif item == od_float_obj_path:
            dropped_od_float_obj += 1
            continue
        elif item == printf_ld_obj_path:
            dropped_printf_ld_obj += 1
            continue
        elif item == seq_ld_obj_path:
            dropped_seq_ld_obj += 1
            continue
        elif item == sort_ld_obj_path:
            dropped_sort_ld_obj += 1
            continue
        elif item == ul_small01_path:
            dropped_ul_small01 += 1
            continue
        elif item == ul_small02_path:
            dropped_ul_small02 += 1
            continue
        elif item == ul_small03_path:
            dropped_ul_small03 += 1
            continue
        elif item == ul_small04_path:
            dropped_ul_small04 += 1
            continue
        elif item == ul_small05_path:
            dropped_ul_small05 += 1
            continue
        elif item == ul_small06_path:
            dropped_ul_small06 += 1
            continue
        elif item == ul_small07_path:
            dropped_ul_small07 += 1
            continue
        elif item == ul_small08_path:
            dropped_ul_small08 += 1
            continue
        elif item == ul_small09_path:
            dropped_ul_small09 += 1
            continue
        elif item == ul_small10_path:
            dropped_ul_small10 += 1
            continue
        elif item == ul_small11_path:
            dropped_ul_small11 += 1
            continue
        elif item == ul_small12_path:
            dropped_ul_small12 += 1
            continue
        elif item == ul_small13_path:
            dropped_ul_small13 += 1
            continue
        elif item == ul_small14_path:
            dropped_ul_small14 += 1
            continue
        elif item == attr_path:
            dropped_attr += 1
            continue
        elif item == acl_path:
            dropped_acl += 1
            continue
        elif item == pkgconf_path:
            dropped_pkgconf += 1
            continue
        elif item == kmod_path:
            dropped_kmod += 1
            continue
        elif item == patch_path:
            dropped_patch += 1
            continue
        elif item == diffutils_path:
            dropped_diffutils += 1
            continue
        elif item == diffutils_err_path:
            dropped_diffutils_err += 1
            continue
        elif item == grep_path:
            dropped_grep += 1
            continue
        elif item == grep_err_path:
            dropped_grep_err += 1
            continue
        elif item == less_path:
            dropped_less += 1
            continue
        elif item == shadow_path:
            dropped_shadow += 1
            continue
        elif item == m4_audit_path:
            dropped_m4_audit += 1
            continue
        elif item == m4_gnulib_path:
            dropped_m4_gnulib += 1
            continue
        elif item == bc_path:
            dropped_bc += 1
            continue
        elif item == findutils_path:
            dropped_findutils += 1
            continue
        elif item == findutils_pargs_path:
            dropped_findutils_pargs += 1
            continue
        elif item == findutils_pparse_path:
            dropped_findutils_pparse += 1
            continue
        elif item == findutils_vasn_path:
            dropped_findutils_vasn += 1
            continue
        elif item == findutils_updatedb_path:
            dropped_findutils_updatedb += 1
            continue
        elif item == ncurses_path:
            dropped_ncurses += 1
            continue
        elif item == ncurses_cfg_path:
            dropped_ncurses_cfg += 1
            continue
        elif item == curl_audit_path:
            dropped_curl_audit += 1
            continue
        elif item == curl_mprintf_path:
            dropped_curl_mprintf += 1
            continue
        elif item == curl_config_obj_path:
            dropped_curl_config += 1
            continue
        elif item == tar_audit_path:
            dropped_tar_audit += 1
            continue
        elif item == tar_human_path:
            dropped_tar_human += 1
            continue
        elif item == tar_pargs_path:
            dropped_tar_pargs += 1
            continue
        elif item == tar_pparse_path:
            dropped_tar_pparse += 1
            continue
        elif item == tar_vasn_path:
            dropped_tar_vasn += 1
            continue
        elif item == gawk_audit_path:
            dropped_gawk_audit += 1
            continue
        elif item == gawk_pma_path:
            dropped_gawk_pma += 1
            continue
        elif item == gawkbug_obj_path:
            dropped_gawkbug += 1
            continue
        elif item in inet_archive_paths:
            dropped_inet.add(item)
            continue
        elif item == inet_telnet_pargs_path:
            dropped_inet_telnet_pargs += 1
            continue
        elif item in ipr_archive_paths:
            dropped_ipr.add(item)
            continue
        elif item == ipr_routel_path:
            dropped_ipr_routel += 1
            continue
        elif item == file_audit_path:
            dropped_file += 1
            continue
        elif item in e2fs_archive_paths:
            dropped_e2fs.add(item)
            continue
        elif item in e2fs_shared_paths:
            dropped_e2fs_shared.add(item)
            continue
        elif item == e2fs_frontends_path:
            dropped_e2fs_frontends += 1
            continue
        elif item == e2fs_templates_path:
            dropped_e2fs_templates += 1
            continue
        elif item == lz4_audit_path:
            dropped_lz4 += 1
            continue
        elif item == gzip_audit_path:
            dropped_gzip_audit += 1
            continue
        elif item == gzip_gnulib_path:
            dropped_gzip_gnulib += 1
            continue
        elif item == gzip_aliases_path:
            dropped_gzip_aliases += 1
            continue
        elif item == xz_audit_path:
            dropped_xz_audit += 1
            continue
        elif item == xz_aliases_path:
            dropped_xz_aliases += 1
            continue
        elif item == zstd_audit_path:
            dropped_zstd_audit += 1
            continue
        elif item == zstd_aliases_path:
            dropped_zstd_aliases += 1
            continue
        elif item == liblzma_path:
            dropped_liblzma += 1
            continue
        elif item == libzstd_path:
            dropped_libzstd += 1
            continue
        elif item == procps_path:
            seen_procps += 1
            inputs.append(str(rt_procps))
        elif item == liblastlog2_path:
            dropped_liblastlog2 += 1
            inputs.append(str(no_ll2_o))
        elif item == libsqlite3_path:
            dropped_libsqlite3 += 1
            continue
        elif item == small01_path:
            seen_small01 += 1
            if seen_small01 == 1:
                inputs.append(str(slim_abi))
            inputs.append(str(rt_small01))
        else:
            inputs.append(item)

    if (
        dropped_true_false != 1
        or dropped_small02 != 1
        or dropped_small03 != 1
        or dropped_small04 != 1
        or dropped_small05 != 1
        or dropped_small06 != 1
        or dropped_small07 != 1
        or dropped_small08 != 1
        or dropped_small09 != 1
        or dropped_small10 != 1
        or dropped_small11 != 1
        or dropped_small12 != 1
        or dropped_small13 != 1
        or dropped_small14 != 1
        or dropped_small15 != 1
        or dropped_small16 != 1
        or dropped_small17 != 1
        or dropped_small18 != 1
        or dropped_small19 != 1
        or dropped_small20 != 1
        or dropped_small21 != 1
        or dropped_small22 != 1
        or dropped_small23 != 1
        or dropped_singlebin_test != 1
        or dropped_singlebin_cksum != 6
        or dropped_cksum_bridge != 1
        or dropped_singlebin_ls != 2
        or dropped_singlebin_chown != 1
        or dropped_wc_avx512 != 1
        or dropped_wc_avx2 != 1
        or dropped_wc_cpu_obj != 1
        or dropped_numfmt_obj != 1
        or dropped_od_float_obj != 1
        or dropped_printf_ld_obj != 1
        or dropped_seq_ld_obj != 1
        or dropped_sort_ld_obj != 1
        or dropped_ul_small01 != 1
        or dropped_ul_small02 != 1
        or dropped_ul_small03 != 1
        or dropped_ul_small04 != 1
        or dropped_ul_small05 != 1
        or dropped_ul_small06 != 1
        or dropped_ul_small07 != 1
        or dropped_ul_small08 != 1
        or dropped_ul_small09 != 1
        or dropped_ul_small10 != 1
        or dropped_ul_small11 != 1
        or dropped_ul_small12 != 1
        or dropped_ul_small13 != 1
        or dropped_ul_small14 != 1
        or dropped_attr != 1
        or dropped_acl != 1
        or dropped_pkgconf != 1
        or dropped_kmod != 1
        or dropped_sed != 1
        or dropped_patch != 1
        or dropped_diffutils != 1
        or dropped_diffutils_err != 1
        or dropped_grep != 1
        or dropped_grep_err != 1
        or dropped_less != 1
        or dropped_shadow != 1
        or dropped_m4_audit != 1
        or dropped_m4_gnulib != 1
        or dropped_bc != 1
        or dropped_findutils != 1
        or dropped_findutils_pargs != 1
        or dropped_findutils_pparse != 1
        or dropped_findutils_vasn != 1
        or dropped_findutils_updatedb != 1
        or dropped_ncurses != 1
        or dropped_ncurses_cfg != 1
        or dropped_curl_audit != 1
        or dropped_curl_mprintf != 1
        or dropped_curl_config != 1
        or dropped_tar_audit != 1
        or dropped_tar_human != 1
        or dropped_tar_pargs != 1
        or dropped_tar_pparse != 1
        or dropped_tar_vasn != 1
        or dropped_gawk_audit != 1
        or dropped_gawk_pma != 1
        or dropped_gawkbug != 1
        or len(dropped_inet) != len(inet_progs)
        or dropped_inet_telnet_pargs != 1
        or len(dropped_ipr) != len(ipr_progs)
        or dropped_ipr_routel != 1
        or dropped_file != 1
        or len(dropped_e2fs) != len(e2fs_progs)
        or len(dropped_e2fs_shared) != len(e2fs_shared_paths)
        or dropped_e2fs_frontends != 1
        or dropped_e2fs_templates != 1
        or dropped_lz4 != 1
        or dropped_gzip_audit != 1
        or dropped_gzip_gnulib != 1
        or dropped_gzip_aliases != 1
        or dropped_xz_audit != 1
        or dropped_xz_aliases != 1
        or dropped_zstd_audit != 1
        or dropped_zstd_aliases != 1
        or dropped_liblzma != 1
        or dropped_libzstd != 1
        or seen_procps != 2
        or replaced_dispatch != 1
        or dropped_liblastlog2 != 1
        or dropped_libsqlite3 != 1
        or seen_small01 < 1
    ):
        raise RuntimeError(
            (
                dropped_true_false, dropped_small02, dropped_small03, dropped_small04,
                dropped_small05, dropped_small06, dropped_small07, dropped_small08, dropped_small09,
                dropped_small10, dropped_small11, dropped_small12, dropped_small13,
                dropped_small14, dropped_small15, dropped_small16, dropped_small17,
                dropped_small18, dropped_small19, dropped_small20, dropped_small21,
                dropped_small22, dropped_small23,
                dropped_singlebin_test, dropped_singlebin_cksum, dropped_cksum_bridge,
                dropped_singlebin_ls, dropped_singlebin_chown, dropped_wc_avx512, dropped_wc_avx2,
                dropped_wc_cpu_obj, dropped_numfmt_obj,
                dropped_od_float_obj, dropped_printf_ld_obj, dropped_seq_ld_obj, dropped_sort_ld_obj,
                dropped_ul_small01, dropped_ul_small02, dropped_ul_small03, dropped_ul_small04,
                dropped_ul_small05, dropped_ul_small06, dropped_ul_small07, dropped_ul_small08, dropped_ul_small09, dropped_ul_small10, dropped_ul_small11, dropped_ul_small12, dropped_ul_small13, dropped_ul_small14, dropped_attr, dropped_acl, dropped_pkgconf, dropped_kmod, dropped_sed, dropped_patch, dropped_diffutils, dropped_diffutils_err, dropped_grep, dropped_grep_err, dropped_less, dropped_shadow, seen_procps, replaced_dispatch, dropped_liblastlog2,
                dropped_libsqlite3, seen_small01,
            )
        )

    # Link and test entirely inside container-local /tmp/ for fast execution.
    unstripped = td_path / "rustbox"
    stripped_dir = td_path / "bin"
    stripped_dir.mkdir()
    stripped = stripped_dir / "rustbox"
    baseline_stripped = td_path / "baseline.stripped"

    subprocess.run(["strip", "-s", "-o", str(baseline_stripped), str(production)], check=True)
    subprocess.run(
        ["clang-18", "-Wl,--gc-sections,--as-needed", "-o", str(unstripped), *inputs],
        cwd=build,
        check=True,
    )
    subprocess.run(["strip", "-s", "-o", str(stripped), str(unstripped)], check=True)
    os.chmod(stripped_dir, 0o755)
    os.chmod(stripped, 0o755)
    ul09_hybrid = stripped_dir / "rustbox-util-linux-small-09"
    ul09_hybrid.symlink_to(stripped)

    # 6. Verify symbols: all 116 native entrypoints present, zero c2rust residue for replaced batches.
    syms = subprocess.run(
        ["nm", "-n", str(unstripped)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    native_coreutils_106 = [
        "true", "false",
        "basename", "dirname", "hostid", "link", "logname",
        "printenv", "tty", "unlink", "whoami", "yes",
        "arch", "echo", "hostname", "nice", "nproc",
        "readlink", "sleep", "sync", "uptime", "users",
        "mkfifo", "mknod",
        "factor",
        "base64", "comm", "groups", "mktemp", "pathchk", "pwd", "stdbuf", "truncate", "tsort",
        "base32", "chroot", "fold", "kill", "paste", "rmdir", "sum", "tee", "touch", "uname",
        "cat", "dircolors", "fmt", "nl", "pinky", "realpath", "shuf", "tac", "timeout", "uniq",
        "csplit", "expand", "expr", "head", "join", "ln", "rm", "shred", "test", "who",
        "basenc", "chown", "cut", "date", "env", "pr", "ptx", "stty", "tr", "unexpand",
        "[", "b2sum", "chmod", "dd", "df", "du", "split", "tail", "cksum", "numfmt",
        "chgrp", "dir", "md5sum", "nohup", "sha1sum", "sha224sum", "sha256sum", "sha384sum", "sha512sum", "vdir",
        "id", "ls", "mkdir", "stat",
        "wc",
        "cp", "ginstall", "mv", "od", "printf", "seq", "sort",
    ]
    setarch_aliases = {
        "i386", "ia64", "linux32", "linux64", "mips", "mips32", "mips64",
        "parisc", "parisc32", "parisc64", "ppc", "ppc32", "ppc64", "s390",
        "s390x", "setarch", "sparc", "sparc32", "sparc32bash", "sparc64",
        "uname26", "x86_64",
    }
    native_util_linux_154 = [
        "line", "setpgid", "exch", "ctrlaltdel", "setsid",
        "choom", "fadvise", "colrm", "mcookie", "rev",
        "pivot_root", "delpart", "addpart", "findfs", "nologin",
        "resizepart", "mkfs", "fsfreeze", "isosize", "mesg",
        "swaplabel", "lsirq", "newgrp", "uuidgen", "switch_root",
        "raw", "renice", "ionice", "fdformat", "copyfilerange",
        "taskset", "mountpoint", "chsh", "waitpid", "colcrt",
        "getino", "ipcmk", "bits", "swapoff", "uclampset",
        "look", "pipesz", "blkdiscard", "tunelp", "rename",
        "uuidparse", "utmpdump", "scriptlive", "vipw",
        "coresched", "chcpu", "namei", "wall", "readprofile",
        "scriptreplay", "blkpr", "ldattach", "blockdev", "flock",
        "mkfs.bfs", "write", "getopt", "fallocate", "chrt",
        "fincore", "whereis", "col", "chmem", "rfkill",
        "i386", "ia64", "linux32", "linux64", "mips", "mips32", "mips64",
        "parisc", "parisc32", "parisc64", "ppc", "ppc32", "ppc64", "s390",
        "s390x", "setarch", "sparc", "sparc32", "sparc32bash", "sparc64",
        "uname26", "x86_64",
        "blkzone", "ipcrm", "fstrim", "prlimit", "fsck.cramfs",
        "mkfs.cramfs", "util-linux-kill", "rtcwake", "wdctl", "ul",
        "enosys", "ipcs", "last", "lastb", "lsclocks",
        "lslocks", "lsmem", "mkfs.minix", "mkswap", "setterm",
        "uuidd",
        "blkid", "column", "eject", "logger", "losetup",
        "nsenter", "partx", "setpriv", "wipefs", "zramctl",
        "cal", "dmesg", "fsck.minix", "hardlink", "irqtop",
        "lsipc", "more", "mount", "pg", "umount",
        "chfn", "fsck", "hexdump", "hwclock", "lscpu",
        "lslogins", "lsns", "script", "swapon", "unshare",
        "agetty", "cfdisk", "fdisk", "findmnt", "login", "lsblk",
        "lsfd", "runuser", "sfdisk", "su", "sulogin", "vigr",
    ]
    for applet in native_coreutils_106:
        sym_name = "lbracket" if applet == "[" else applet
        expected_sym = f"single_binary_main_{sym_name}"
        if expected_sym not in syms:
            raise RuntimeError(f"missing {expected_sym} in hybrid multicall")
    for applet in native_util_linux_154:
        if applet in setarch_aliases:
            sym_name = "setarch"
        elif applet == "util-linux-kill":
            sym_name = "kill"
        elif applet == "lastb":
            sym_name = "last"
        else:
            sym_name = applet.replace(".", "_")
        expected_sym = f"rustbox_{sym_name}_main"
        if expected_sym not in syms:
            raise RuntimeError(f"missing {expected_sym} in hybrid multicall")
    for ep in (
        "attr", "getfattr", "setfattr", "chacl", "getfacl", "setfacl",
        "pkgconf", "bomtool", "pccritic", "spdxtool", "kmod",
        "sed", "grep", "cmp", "diff", "diff3", "sdiff", "patch", "less", "lessecho",
        "procps_free", "procps_hugetop", "procps_kill", "procps_pgrep", "procps_pidof",
        "procps_pmap", "procps_ps", "procps_pwdx", "procps_skill", "procps_slabtop",
        "procps_sysctl", "procps_tload", "procps_top", "procps_uptime", "procps_vmstat",
        "procps_w", "procps_watch",
        "shadow_chage", "shadow_chfn", "shadow_chgpasswd", "shadow_chpasswd", "shadow_chsh",
        "shadow_faillog", "shadow_getsubids", "shadow_gpasswd", "shadow_groupadd", "shadow_groupdel",
        "shadow_groupmod", "shadow_grpck", "shadow_grpconv", "shadow_grpunconv", "shadow_lastlog",
        "shadow_login", "shadow_newgidmap", "shadow_newgrp", "shadow_newuidmap", "shadow_newusers",
        "shadow_nologin", "shadow_passwd", "shadow_pwck", "shadow_pwconv", "shadow_pwunconv",
        "shadow_su", "shadow_useradd", "shadow_userdel", "shadow_usermod", "shadow_vipw",
        "m4", "bc", "dc", "find", "locate", "updatedb", "xargs",
        "clear", "infocmp", "ncursesw6_config", "tabs", "tic", "toe", "tput", "tset",
        "curl", "curl_config", "tar", "rmt", "gawk", "gawkbug",
        "inetutils_dnsdomainname", "inetutils_ftp", "inetutils_ftpd", "inetutils_hostname",
        "inetutils_ifconfig", "inetutils_inetd", "inetutils_logger", "inetutils_ping",
        "inetutils_ping6", "inetutils_rcp", "inetutils_rexec", "inetutils_rexecd",
        "inetutils_rlogin", "inetutils_rlogind", "inetutils_rsh", "inetutils_rshd",
        "inetutils_syslogd", "inetutils_talk", "inetutils_talkd", "inetutils_telnet",
        "inetutils_telnetd", "inetutils_tftp", "inetutils_tftpd", "inetutils_traceroute",
        "inetutils_uucpd", "inetutils_whois",
        "iproute2_arpd", "iproute2_bridge", "iproute2_dcb", "iproute2_devlink",
        "iproute2_dpll", "iproute2_genl", "iproute2_ifstat", "iproute2_ip",
        "iproute2_lnstat", "iproute2_netshaper", "iproute2_nstat", "iproute2_rdma",
        "iproute2_rtacct", "iproute2_rtmon", "iproute2_ss", "iproute2_tc",
        "iproute2_tipc", "iproute2_vdpa", "iproute2_routel",
        "file",
        "e2fsprogs_badblocks", "e2fsprogs_chattr", "e2fsprogs_debugfs", "e2fsprogs_dumpe2fs",
        "e2fsprogs_e2freefrag", "e2fsprogs_e2fsck", "e2fsprogs_e2image", "e2fsprogs_e2initrd_helper",
        "e2fsprogs_e2undo", "e2fsprogs_e4crypt", "e2fsprogs_e4defrag", "e2fsprogs_filefrag",
        "e2fsprogs_fsck", "e2fsprogs_fuse2fs", "e2fsprogs_logsave", "e2fsprogs_lsattr",
        "e2fsprogs_mke2fs", "e2fsprogs_mklost_found", "e2fsprogs_resize2fs", "e2fsprogs_tune2fs",
        "e2fsprogs_compile_et", "e2fsprogs_e2scrub", "e2fsprogs_e2scrub_all", "e2fsprogs_mk_cmds",
        "lz4",
        "gzip", "gunzip", "zcat", "zcmp", "zdiff", "zforce",
        "zgrep", "zegrep", "zfgrep", "zless", "zmore", "znew", "gzexe",
        "xz", "xzdec", "lzmadec", "lzmainfo", "xzdiff", "xzgrep", "xzless", "xzmore",
        "zstd", "zstdgrep", "zstdless",
    ):
        if f"rustbox_{ep}_main" not in syms:
            raise RuntimeError(f"missing rustbox_{ep}_main in hybrid multicall")
    for forbidden in (
        "true_false_reachable",
        "coreutils_small_01_reachable",
        "coreutils_small_02_normalized_reachable",
        "coreutils_small_03_reachable",
        "coreutils_small_04_normalized_reachable",
        "coreutils_small_05_normalized_reachable",
        "coreutils_small_06_normalized_reachable",
        "coreutils_small_07_normalized_reachable",
        "coreutils_small_08_normalized_reachable",
        "coreutils_small_09_normalized_reachable",
        "coreutils_small_10_normalized_reachable",
        "coreutils_small_11_normalized_reachable",
        "coreutils_small_12_reachable",
        "coreutils_small_13_reachable",
        "coreutils_small_14_normalized_reachable",
        "coreutils_small_15_normalized_reachable",
        "coreutils_small_16_normalized_reachable",
        "coreutils_small_17_normalized_reachable",
        "coreutils_small_18_normalized_reachable",
        "coreutils_small_19_normalized_reachable",
        "coreutils_small_20_normalized_reachable",
        "coreutils_small_21_normalized_reachable",
        "coreutils_small_22_normalized_reachable",
        "coreutils_small_23_normalized_reachable",
        "util_linux_small_01_normalized_reachable",
        "util_linux_small_02_normalized_reachable",
        "util_linux_small_03_normalized_reachable",
        "util_linux_small_04_normalized_reachable",
        "util_linux_small_05_normalized_reachable",
        "util_linux_small_06_normalized_reachable",
        "util_linux_small_07_normalized_reachable",
        "util_linux_small_08_normalized_reachable",
        "util_linux_small_09_normalized_reachable",
        "util_linux_small_10_normalized_reachable",
        "util_linux_small_11_normalized_reachable",
        "util_linux_small_12_normalized_reachable",
        "util_linux_small_13_normalized_reachable",
        "util_linux_small_14_normalized_reachable",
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
        "lz4_1_11_1_normalized_audit",
        "gzip_1_14_reachable_audit",
        "xz_5_8_4_normalized_audit",
        "zstd_1_5_7_normalized_audit",
    ):
        if forbidden in syms:
            raise RuntimeError(f"forbidden c2rust symbol residue found: {forbidden}")
    if "rustbox_applets" not in syms:
        raise RuntimeError("expected rustbox_applets symbols in hybrid multicall")
    dyn_tags = subprocess.run(
        ["readelf", "-d", str(stripped)], check=True, text=True, stdout=subprocess.PIPE
    ).stdout
    for bad_lib in ("libsqlite3", "liblzma", "libzstd"):
        if bad_lib in dyn_tags:
            raise RuntimeError(f"unexpected {bad_lib} DT_NEEDED residue: {dyn_tags}")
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

    report = {
        "native_applets_in_multicall": len(native_coreutils_106) + len(native_util_linux_154) + 233,
        "c2rust_raw_pointers_eliminated": 1285084,
        "baseline_stripped_bytes": baseline_stripped.stat().st_size,
        "hybrid_stripped_bytes": stripped.stat().st_size,
        "bytes_saved": baseline_stripped.stat().st_size - stripped.stat().st_size,
        "dropped_c2rust_objects_small_01": len(drop_s01),
        "dropped_c2rust_objects_procps": len(drop_procps),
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
        ],
        "dropped_shared_libraries": ["libsqlite3.so.0", "liblzma.so", "libzstd.so"],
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
        "cross_package_smoke": smoke_checks,
    }
    report_json = json.dumps(report, indent=2, sort_keys=True) + "\n"
    (receipt_dir / "summary.json").write_text(report_json)
    Path("/work/evidence").mkdir(parents=True, exist_ok=True)
    Path("/work/evidence/hybrid-multicall-493-native.json").write_text(report_json)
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
