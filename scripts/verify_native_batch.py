#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Audit, build, differentially verify, and Valgrind-check native safe-Rust applets."""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TOOL_IMAGE = os.environ.get("RUSTBOX_TOOL_IMAGE", "rustbox-e2fsprogs:2026-11-24")
CLANG_ORACLE = "/rustbox-coreutils/canonical-clang-no-security-compdb/src/coreutils"
GCC_ORACLE = "/rustbox-coreutils/canonical-gcc-no-security-compdb/src/coreutils"

SAFE_DIRS = [
    ROOT / "crates" / "rustbox-core" / "src",
    ROOT / "crates" / "rustbox-applets" / "src",
    ROOT / "src",
]
SAFE_ROOTS = [
    ROOT / "crates" / "rustbox-core" / "src" / "lib.rs",
    ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs",
    ROOT / "src" / "lib.rs",
    ROOT / "src" / "main.rs",
]
BOUNDARY_DIRS = [
    ROOT / "crates" / "rustbox-sys" / "src",
    ROOT / "crates" / "rustbox-multicall-abi" / "src",
]

PTR_RE = re.compile(r"\*\s*(?:const|mut)\b")
UNSAFE_RE = re.compile(r"\bunsafe\b")


def audit_rust_sources() -> dict[str, object]:
    for root_file in SAFE_ROOTS:
        text = root_file.read_text(encoding="utf-8")
        if "#![forbid(unsafe_code)]" not in text:
            raise AssertionError(f"missing #![forbid(unsafe_code)] in {root_file}")

    safe_ptrs = 0
    safe_unsafes = 0
    safe_files = 0
    for d in SAFE_DIRS:
        for path in sorted(d.rglob("*.rs")):
            safe_files += 1
            text = path.read_text(encoding="utf-8")
            ptrs = len(PTR_RE.findall(text))
            unsafes = len(UNSAFE_RE.findall(text))
            if path in SAFE_ROOTS:
                unsafes = max(0, unsafes - 1)  # ignore `#![forbid(unsafe_code)]`
            if ptrs:
                raise AssertionError(f"raw pointer found in {path}: {ptrs}")
            if unsafes:
                raise AssertionError(f"unsafe keyword found in {path}: {unsafes}")
            safe_ptrs += ptrs
            safe_unsafes += unsafes

    sys_ptrs = 0
    sys_unsafes = 0
    sys_files = 0
    for bdir in BOUNDARY_DIRS:
        if not bdir.is_dir():
            continue
        for path in sorted(bdir.rglob("*.rs")):
            sys_files += 1
            text = path.read_text(encoding="utf-8")
            sys_ptrs += len(PTR_RE.findall(text))
            sys_unsafes += len(UNSAFE_RE.findall(text))

    proofs_dir = ROOT / "proofs"
    lean_files = 0
    for path in sorted(proofs_dir.rglob("*.lean")):
        if ".lake" in path.parts:
            continue
        lean_files += 1
        text = path.read_text(encoding="utf-8")
        if "sorry" in text:
            raise AssertionError(f"sorry found in {path}")
        if re.search(r"\baxiom\b", text):
            raise AssertionError(f"axiom found in {path}")

    return {
        "safe_crates": {
            "files": safe_files,
            "raw_pointers": safe_ptrs,
            "unsafe_tokens": safe_unsafes,
        },
        "quarantined_boundary": {
            "files": sys_files,
            "raw_pointers": sys_ptrs,
            "unsafe_tokens": sys_unsafes,
        },
        "lean_proof_files_sorry_free": lean_files,
    }


def run_in_container(cmd: str) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, RUSTBOX_TOOL_IMAGE=TOOL_IMAGE)
    proc = subprocess.run(
        [str(ROOT / "scripts" / "run_tool.sh"), "sh", "-lc", cmd],
        cwd=ROOT,
        env=env,
        text=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"container command failed ({proc.returncode}): {cmd}")
    return proc


def main() -> int:
    audit = audit_rust_sources()
    print("Source audit:", json.dumps(audit, sort_keys=True))

    out_dir = ROOT / "work" / "tmp" / "native-batches"
    out_dir.mkdir(parents=True, exist_ok=True)
    rel_out = "work/tmp/native-batches"

    container_script = f"""
set -eu
cargo test --workspace --offline
RUSTFLAGS="-C relocation-model=static -C panic=abort -C link-arg=-no-pie -C link-arg=-nostdlib -C link-arg=-static -C link-arg=-Wl,--gc-sections,--build-id=sha1" \\
  cargo build --release --offline -p rustbox-multicall-abi --bin rustbox-freestanding --features freestanding --target-dir /work/target/freestanding
mkdir -p /tmp/rustbox-native-bin /work/{rel_out} /work/evidence
strip --strip-all -o /tmp/rustbox-native-bin/rustbox /work/target/freestanding/release/rustbox-freestanding
ln -sf /tmp/rustbox-native-bin/rustbox /tmp/rustbox-native-bin/rustbox-util-linux-small-09
ls -l /tmp/rustbox-native-bin/rustbox
if readelf -d /tmp/rustbox-native-bin/rustbox | grep -q NEEDED; then
  echo "unexpected DT_NEEDED in freestanding rustbox" >&2
  exit 1
fi
readelf -r /tmp/rustbox-native-bin/rustbox | grep -q "There are no relocations in this file."
stat -c '%s' /tmp/rustbox-native-bin/rustbox > /work/{rel_out}/size.txt
cp -f /rustbox-coreutils/canonical-clang-no-security-compdb/src/libstdbuf.so /tmp/rustbox-native-bin/libstdbuf.so

python3 - <<'PY'
import json, os, subprocess, tempfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

hybrid = "/tmp/rustbox-native-bin/rustbox"
jobs = []
for batch in ("01", "02", "03", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23"):
    for label, oracle in (("clang", "{CLANG_ORACLE}"), ("gcc", "{GCC_ORACLE}")):
        jobs.append(["python3", f"/work/tests/coreutils_small_{{batch}}_differential.py", "--canonical", oracle, "--hybrid", hybrid, "--output", f"/work/{rel_out}/diff-{{batch}}-{{label}}.json"])
for label, oracle in (("clang", "{CLANG_ORACLE}"), ("gcc", "{GCC_ORACLE}")):
    jobs.append(["python3", "/work/tests/coreutils_small_04_differential.py", "--exclude", "runcon", "--relocate-stdbuf", "--canonical", oracle, "--hybrid", hybrid, "--output", f"/work/{rel_out}/diff-04-{{label}}.json"])
    jobs.append(["python3", "/work/tests/coreutils_true_false_differential.py", "--canonical", oracle, "--hybrid", hybrid, "--output", f"/work/{rel_out}/diff-tf-{{label}}.json"])
for label, udir in (("clang", "/rustbox-util-linux/canonical-clang-compdb"), ("gcc", "/rustbox-util-linux/canonical-gcc-compdb")):
    for ulb in ("01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "14"):
        cmd = ["python3", f"/work/tests/util-linux-small-{{ulb}}-differential.py"]
        if ulb == "05":
            cmd.extend(["--exclude", "lastlog2"])
        target_bin = "/tmp/rustbox-native-bin/rustbox-util-linux-small-09" if ulb == "09" else hybrid
        cmd.extend(["--canonical-directory", udir, "--hybrid", target_bin, "--output", f"/work/{rel_out}/diff-ul-{{ulb}}-{{label}}.json"])
        jobs.append(cmd)


# Wave 24: attr 2.6.0, acl 2.4.0, pkgconf 3.0.11, kmod 34.3
w24_dir = Path("/tmp/rustbox-wave24-farm")
w24_dir.mkdir(parents=True, exist_ok=True)
for app in ("attr", "getfattr", "setfattr"):
    for lbl, src_dir in (("oracle-clang", "/rustbox-attr/canonical-clang"), ("oracle-gcc", "/rustbox-attr/canonical-gcc")):
        dst = w24_dir / f"{{app}}-{{lbl}}"
        dst.unlink(missing_ok=True)
        dst.symlink_to(f"{{src_dir}}/{{app}}")
    hdst = w24_dir / f"{{app}}-hybrid"
    hdst.unlink(missing_ok=True)
    hdst.symlink_to(hybrid)
for app in ("chacl", "getfacl", "setfacl"):
    for lbl, src_dir in (("oracle-clang", "/rustbox-acl/canonical-clang"), ("oracle-gcc", "/rustbox-acl/canonical-gcc")):
        dst = w24_dir / f"{{app}}-{{lbl}}"
        dst.unlink(missing_ok=True)
        dst.symlink_to(f"{{src_dir}}/{{app}}")
    hdst = w24_dir / f"{{app}}-hybrid"
    hdst.unlink(missing_ok=True)
    hdst.symlink_to(hybrid)

pkg_h = w24_dir / "pkgconf-hybrid"
pkg_h.mkdir(exist_ok=True)
for app in ("pkgconf", "pkg-config", "bomtool", "pccritic", "spdxtool"):
    dst = pkg_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)
for lbl, src_dir in (("clang", "/rustbox-pkgconf/canonical-clang-static"), ("gcc", "/rustbox-pkgconf/canonical-gcc-static")):
    cdir = w24_dir / f"pkgconf-{{lbl}}"
    cdir.mkdir(exist_ok=True)
    for app in ("pkgconf", "bomtool", "pccritic", "spdxtool"):
        dst = cdir / app
        dst.unlink(missing_ok=True)
        dst.symlink_to(f"{{src_dir}}/{{app}}")
    pc_dst = cdir / "pkg-config"
    pc_dst.unlink(missing_ok=True)
    pc_dst.symlink_to(f"{{src_dir}}/pkgconf")

kmod_h = w24_dir / "kmod-hybrid"
kmod_h.mkdir(exist_ok=True)
for app in ("kmod", "depmod", "insmod", "lsmod", "modinfo", "modprobe", "rmmod"):
    dst = kmod_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

less_h = w24_dir / "less-hybrid"
less_h.mkdir(exist_ok=True)
for app in ("less", "lessecho"):
    dst = less_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

# Wave 27: m4 1.4.21, bc 1.08.2, findutils 4.10.0, ncurses 6.6
m4_h = w24_dir / "m4"
m4_h.unlink(missing_ok=True)
m4_h.symlink_to(hybrid)
bc_h = w24_dir / "bc"
bc_h.unlink(missing_ok=True)
bc_h.symlink_to(hybrid)
dc_h = w24_dir / "dc"
dc_h.unlink(missing_ok=True)
dc_h.symlink_to(hybrid)

fu_h = w24_dir / "findutils-hybrid"
for sub in ("find", "xargs", "locate"):
    (fu_h / sub).mkdir(parents=True, exist_ok=True)
for sub, app in (("find", "find"), ("xargs", "xargs"), ("locate", "locate"), ("locate", "updatedb")):
    dst = fu_h / sub / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)
fr_dst = fu_h / "locate" / "frcode"
fr_dst.unlink(missing_ok=True)
fr_dst.symlink_to("/rustbox-findutils/oracle-gcc/locate/frcode")

nc_h = w24_dir / "ncurses-hybrid"
(nc_h / "usr/bin").mkdir(parents=True, exist_ok=True)
(nc_h / "usr/share").mkdir(parents=True, exist_ok=True)
for app in ("captoinfo", "clear", "infocmp", "infotocap", "ncursesw6-config", "reset", "tabs", "tic", "toe", "tput", "tset"):
    dst = nc_h / "usr/bin" / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)
nc_h_lib = nc_h / "usr/lib"
nc_h_lib.unlink(missing_ok=True)
nc_h_lib.symlink_to("/rustbox-ncurses/hybrid/usr/lib")
nc_h_ti = nc_h / "usr/share/terminfo"
nc_h_ti.unlink(missing_ok=True)
nc_h_ti.symlink_to("/rustbox-ncurses/hybrid/usr/share/terminfo")

for lbl, sdir in (("clang", "/rustbox-ncurses/source-clang"), ("gcc", "/rustbox-ncurses/source-gcc")):
    nc_c = w24_dir / f"ncurses-{{lbl}}"
    (nc_c / "usr/bin").mkdir(parents=True, exist_ok=True)
    (nc_c / "usr/share").mkdir(parents=True, exist_ok=True)
    for app in ("clear", "infocmp", "tabs", "tic", "toe", "tput", "tset"):
        dst = nc_c / "usr/bin" / app
        dst.unlink(missing_ok=True)
        dst.symlink_to(f"{{sdir}}/progs/{{app}}")
    for app, tgt in (("captoinfo", "tic"), ("infotocap", "tic"), ("reset", "tset")):
        dst = nc_c / "usr/bin" / app
        dst.unlink(missing_ok=True)
        dst.symlink_to(tgt)
    nc_cfg = nc_c / "usr/bin/ncursesw6-config"
    nc_cfg.unlink(missing_ok=True)
    nc_cfg.symlink_to("/rustbox-ncurses/hybrid/usr/bin/ncursesw6-config")
    nc_clib = nc_c / "usr/lib"
    nc_clib.unlink(missing_ok=True)
    nc_clib.symlink_to(f"{{sdir}}/lib")
    nc_cti = nc_c / "usr/share/terminfo"
    nc_cti.unlink(missing_ok=True)
    nc_cti.symlink_to("/rustbox-ncurses/hybrid/usr/share/terminfo")

# Wave 28: curl 8.23.0, tar 1.35, gawk 5.4.0
curl_h = w24_dir / "curl"
curl_h.unlink(missing_ok=True)
curl_h.symlink_to(hybrid)
curl_cfg_h = w24_dir / "curl-config"
curl_cfg_h.unlink(missing_ok=True)
curl_cfg_h.symlink_to(hybrid)

tar_h = w24_dir / "tar-hybrid"
(tar_h / "usr/bin").mkdir(parents=True, exist_ok=True)
(tar_h / "usr/libexec").mkdir(parents=True, exist_ok=True)
for sub, app in (("usr/bin", "tar"), ("usr/libexec", "rmt")):
    dst = tar_h / sub / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)
for lbl, sdir in (("clang", "/rustbox-tar/source-clang"), ("gcc", "/rustbox-tar/source-gcc")):
    tc = w24_dir / f"tar-{{lbl}}"
    (tc / "usr/bin").mkdir(parents=True, exist_ok=True)
    (tc / "usr/libexec").mkdir(parents=True, exist_ok=True)
    t_dst = tc / "usr/bin/tar"
    t_dst.unlink(missing_ok=True)
    t_dst.symlink_to(f"{{sdir}}/src/tar")
    r_dst = tc / "usr/libexec/rmt"
    r_dst.unlink(missing_ok=True)
    r_dst.symlink_to(f"{{sdir}}/rmt/rmt")

gawk_h = w24_dir / "gawk-hybrid"
gawk_h.mkdir(exist_ok=True)
for app in ("gawk", "gawkbug"):
    dst = gawk_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

# Wave 30: file 5.48, e2fsprogs 1.47.4
file_h = w24_dir / "file"
file_h.unlink(missing_ok=True)
file_h.symlink_to(hybrid)
e2_h = w24_dir / "e2fs-dispatch"
e2_h.mkdir(exist_ok=True)
for app in ("e2scrub", "e2scrub_all", "compile_et", "mk_cmds"):
    dst = e2_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

# Wave 31: lz4 1.11.1, gzip 1.14, zstd 1.5.7, xz 5.8.4
import shutil
lz4_h = w24_dir / "lz4-hybrid"
lz4_h.mkdir(exist_ok=True)
for app in ("lz4", "lz4c", "lz4cat", "unlz4"):
    dst = lz4_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

gzip_h = w24_dir / "gzip-hybrid"
gzip_h.mkdir(exist_ok=True)
for app in ("gzip", "gunzip", "zcat", "uncompress", "zcmp", "zdiff", "zforce", "zgrep", "zegrep", "zfgrep", "zless", "zmore", "znew", "gzexe", "less"):
    dst = gzip_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

zstd_can = w24_dir / "zstd-canonical"
shutil.rmtree(zstd_can, ignore_errors=True)
zstd_can.mkdir(parents=True, exist_ok=True)
(zstd_can / "zstd").symlink_to("/rustbox-zstd/normalized-gcc/programs/zstd")
for app in ("zstdmt", "unzstd", "zstdcat"):
    (zstd_can / app).symlink_to("zstd")
shutil.copy2("/rustbox-zstd/normalized-gcc/programs/zstdgrep", zstd_can / "zstdgrep")
shutil.copy2("/rustbox-zstd/normalized-gcc/programs/zstdless", zstd_can / "zstdless")
(zstd_can / "less").symlink_to("/rustbox-less/normalized-gcc/less")
(zstd_can / "grep").symlink_to(hybrid)
zstd_h = w24_dir / "zstd-hybrid"
zstd_h.mkdir(exist_ok=True)
for app in ("zstd", "zstdmt", "unzstd", "zstdcat", "zstdgrep", "zstdless"):
    dst = zstd_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

xz_can = w24_dir / "xz-canonical"
shutil.rmtree(xz_can, ignore_errors=True)
shutil.copytree("/work/work/analysis/xz-5.8.4/normalized/clang-root/usr/bin", xz_can, symlinks=True)
(xz_can / "less").unlink(missing_ok=True)
(xz_can / "less").symlink_to("/work/work/analysis/less-710/normalized/clang/less")
xz_h = w24_dir / "xz-hybrid"
xz_h.mkdir(exist_ok=True)
for app in (
    "xz", "unxz", "xzcat", "lzma", "unlzma", "lzcat", "xzdec", "lzmadec", "lzmainfo",
    "xzdiff", "xzcmp", "xzegrep", "xzfgrep", "xzgrep", "xzless", "xzmore",
    "lzdiff", "lzcmp", "lzgrep", "lzegrep", "lzfgrep", "lzmore", "lzless", "less",
):
    dst = xz_h / app
    dst.unlink(missing_ok=True)
    dst.symlink_to(hybrid)

# Wave 32: flex 2.6.4, bison 3.8.2
flex_h = w24_dir / "flex"
flex_h.unlink(missing_ok=True)
flex_h.symlink_to(hybrid)
bison_h = w24_dir / "bison"
bison_h.unlink(missing_ok=True)
bison_h.symlink_to(hybrid)
yacc_h = w24_dir / "yacc"
yacc_h.unlink(missing_ok=True)
yacc_h.symlink_to(hybrid)

for lbl in ("clang", "gcc"):
    jobs.append(["python3", "/work/tests/attr-oracle-differential.py", "--gcc-directory", str(w24_dir), "--gcc-suffix", f"oracle-{{lbl}}", "--clang-directory", str(w24_dir), "--clang-suffix", "hybrid", "--output", f"/work/{rel_out}/diff-attr-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/acl-oracle-differential.py", "--gcc-directory", str(w24_dir), "--gcc-suffix", f"oracle-{{lbl}}", "--clang-directory", str(w24_dir), "--clang-suffix", "hybrid", "--output", f"/work/{rel_out}/diff-acl-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/pkgconf-differential.py", "--canonical-dir", str(w24_dir / f"pkgconf-{{lbl}}"), "--hybrid-dir", str(pkg_h), "--output", f"/work/{rel_out}/diff-pkgconf-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/kmod-oracle-differential.py", "--gcc-root", f"/rustbox-kmod/oracle-{{lbl}}", "--clang-root", str(kmod_h), "--output", f"/work/{rel_out}/diff-kmod-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/sed-oracle-differential.py", "--gcc", f"/rustbox-sed/oracle-{{lbl}}/sed/sed", "--clang", hybrid, "--output", f"/work/{rel_out}/diff-sed-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/grep-oracle-differential.py", "--gcc", f"/rustbox-grep/oracle-{{lbl}}/src/grep", "--clang", hybrid, "--output", f"/work/{rel_out}/diff-grep-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/grep-alias-differential.py", "--canonical-directory", f"/rustbox-grep/oracle-{{lbl}}/src", "--rustbox", hybrid, "--output", f"/work/{rel_out}/diff-grep-alias-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/diffutils-oracle-differential.py", "--gcc-cmp", f"/rustbox-diffutils/oracle-{{lbl}}/src/cmp", "--gcc-diff", f"/rustbox-diffutils/oracle-{{lbl}}/src/diff", "--gcc-diff3", f"/rustbox-diffutils/oracle-{{lbl}}/src/diff3", "--gcc-sdiff", f"/rustbox-diffutils/oracle-{{lbl}}/src/sdiff", "--clang-cmp", hybrid, "--clang-diff", hybrid, "--clang-diff3", hybrid, "--clang-sdiff", hybrid, "--output", f"/work/{rel_out}/diff-diffutils-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/patch-oracle-differential.py", "--gcc", f"/rustbox-patch/oracle-{{lbl}}/src/patch", "--clang", hybrid, "--output", f"/work/{rel_out}/diff-patch-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/less-oracle-differential.py", "--gcc-directory", f"/rustbox-less/oracle-{{lbl}}", "--clang-directory", str(less_h), "--output", f"/work/{rel_out}/diff-less-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/m4-differential.py", "--canonical", f"/rustbox-m4/canonical-{{lbl}}/src/m4", "--hybrid", str(m4_h), "--output", f"/work/{rel_out}/diff-m4-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/bc-oracle-differential.py", "--gcc-bc", f"/rustbox-bc/oracle-{{lbl}}/bc/bc", "--clang-bc", str(bc_h), "--gcc-dc", f"/rustbox-bc/oracle-{{lbl}}/dc/dc", "--clang-dc", str(dc_h), "--output", f"/work/{rel_out}/diff-bc-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/findutils-oracle-differential.py", "--gcc-build", f"/rustbox-findutils/oracle-{{lbl}}", "--clang-build", str(fu_h), "--output", f"/work/{rel_out}/diff-findutils-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/ncurses-oracle-differential.py", "--gcc-root", str(w24_dir / f"ncurses-{{lbl}}"), "--clang-root", str(nc_h), "--output", f"/work/{rel_out}/diff-ncurses-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/curl-oracle-differential.py", "--gcc", f"/rustbox-curl/oracle-{{lbl}}/src/curl", "--clang", str(curl_h), "--output", f"/work/{rel_out}/diff-curl-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/tar-oracle-differential.py", "--gcc-root", str(w24_dir / f"tar-{{lbl}}"), "--clang-root", str(tar_h), "--output", f"/work/{rel_out}/diff-tar-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/gawk-oracle-differential.py", "--gcc-build", f"/rustbox-gawk/oracle-{{lbl}}", "--clang-build", str(gawk_h), "--output", f"/work/{rel_out}/diff-gawk-{{lbl}}.json"])

jobs.append(["python3", "/work/tests/curl-config-frontend.py", "--canonical", "/work/work/analysis/curl-8.23.0/oracle/curl-config-clang", "--native", str(curl_cfg_h), "--output", f"/work/{rel_out}/diff-curl-config.json"])
jobs.append(["python3", "/work/tests/gawkbug-oracle-differential.py", "--canonical", "/rustbox-gawk/normalized-clang/gawkbug", "--rustbox", hybrid, "--output", f"/work/{rel_out}/diff-gawkbug.json"])

for lbl, idir in (("clang", "/rustbox-inetutils/oracle-clang"), ("gcc", "/rustbox-inetutils/oracle-gcc")):
    jobs.append(["python3", "/work/tests/inetutils-multicall-differential.py", "--canonical-root", idir, "--rustbox", hybrid, "--output", f"/work/{rel_out}/diff-inetutils-{{lbl}}.json"])

for lbl, pdir in (("clang", "/rustbox-iproute2/programs-clang-18"), ("gcc", "/rustbox-iproute2/programs-gcc")):
    jobs.append((
        ["python3", "/work/tests/iproute2-multicall-differential.py", "--canonical-root", pdir, "--canonical-routel", f"{{pdir}}/routel", "--rustbox", hybrid, "--output", f"/work/{rel_out}/diff-iproute2-{{lbl}}.json"],
        {{"PATH": f"{{pdir}}:" + os.environ.get("PATH", "")}},
    ))

for lbl, p_prog, p_lib, s_prog in (
    ("clang", "/rustbox-procps/programs-clang-18", "/rustbox-procps/oracle-clang-18/library/.libs", "/rustbox-shadow/programs-clang-18"),
    ("gcc", "/rustbox-procps/programs-gcc", "/rustbox-procps/oracle-gcc/library/.libs", "/rustbox-shadow/programs-gcc"),
):
    jobs.append(["python3", "/work/tests/procps-oracle-differential.py", "--gcc-root", p_prog, "--gcc-library", p_lib, "--clang-root", "/nonexistent", "--clang-library", "/nonexistent", "--clang-multicall", hybrid, "--output", f"/work/{rel_out}/diff-procps-{{lbl}}.json"])
    jobs.append(["python3", "/work/tests/shadow-oracle-differential.py", "--gcc-root", s_prog, "--clang-root", "/nonexistent", "--clang-multicall", hybrid, "--output", f"/work/{rel_out}/diff-shadow-{{lbl}}.json"])

for lbl, f_bin in (("clang", "/rustbox-file/normalized-clang/src/file"), ("gcc", "/rustbox-file/canonical-gcc/src/file")):
    jobs.append(["python3", "/work/tests/file-oracle-differential.py", "--gcc", f_bin, "--clang", str(file_h), "--magic", "/rustbox-file/canonical-gcc/magic/magic", "--upstream-tests", "/rustbox-file/normalized-source/tests", "--output", f"/work/{rel_out}/diff-file-{{lbl}}.json"])
for lbl, e2_root in (("clang", "/rustbox-e2fsprogs/stage-clang-18"), ("gcc", "/rustbox-e2fsprogs/stage-gcc")):
    jobs.append(["python3", "-B", "/work/tests/e2fsprogs-multicall-differential.py", "--canonical-root", e2_root, "--rustbox", hybrid, "--output", f"/work/{rel_out}/diff-e2fsprogs-{{lbl}}.json"])
jobs.append(["python3", "-B", "/work/tests/e2fsprogs-script-frontends.py", "--canonical-root", "/rustbox-e2fsprogs/stage-gcc", "--native", str(e2_h), "--source", "/work/work/upstream/e2fsprogs-1.47.4", "--output", f"/work/{rel_out}/diff-e2fsprogs-frontends.json"])
jobs.append(["python3", "/work/tests/lz4-oracle-differential.py", "--gcc-directory", "/work/work/analysis/lz4-1.11.1/normalized/gcc", "--clang-directory", str(lz4_h), "--output", f"/work/{rel_out}/diff-lz4.json"])
jobs.append(["python3", "/work/tests/gzip-oracle-differential.py", "--gcc-directory", "/rustbox-gzip/normalized-install-gcc/usr/bin", "--clang-directory", str(gzip_h), "--applets", "gzip", "gunzip", "zcat", "uncompress", "zcmp", "zdiff", "zforce", "zgrep", "zegrep", "zfgrep", "zless", "zmore", "znew", "gzexe", "--canonical-less", "/work/work/analysis/less-710/normalized/gcc/less", "--output", f"/work/{rel_out}/diff-gzip.json"])
jobs.append((
    ["python3", "/work/tests/zstd-oracle-differential.py", "--gcc-directory", str(zstd_can), "--clang-directory", str(zstd_h), "--output", f"/work/{rel_out}/diff-zstd.json"],
    {{"PATH": f"{{zstd_can}}:" + os.environ.get("PATH", "")}},
))
jobs.append(["python3", "/work/tests/xz-oracle-differential.py", "--gcc-directory", str(xz_can), "--clang-directory", str(xz_h), "--output", f"/work/{rel_out}/diff-xz.json"])
jobs.append(["python3", "/work/tests/flex-oracle-differential.py", "--gcc", "/rustbox-flex/normalized-gcc/src/flex", "--clang", str(flex_h), "--source", "/rustbox-flex/normalized-source", "--output", f"/work/{rel_out}/diff-flex.json"])
jobs.append(["python3", "/work/tests/flex-hybrid-frontends.py", "--canonical", "/rustbox-flex/normalized-gcc/src/flex", "--hybrid", hybrid, "--source", "/rustbox-flex/normalized-source", "--output", f"/work/{rel_out}/diff-flex-frontends.json"])
jobs.append(["python3", "-B", "/work/tests/bison-oracle-differential.py", "--gcc", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/bin/bison", "--gcc-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--clang", str(bison_h), "--clang-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--right-embedded", "--source", "/work/work/upstream/bison-3.8.2", "--output", f"/work/{rel_out}/diff-bison.json"])
jobs.append(["python3", "-B", "/work/tests/bison-yacc-frontend.py", "--canonical", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/bin/yacc", "--canonical-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--hybrid", str(yacc_h), "--hybrid-datadir", "/work/work/analysis/bison-3.8.2/oracle/gcc-root/usr/share/bison", "--hybrid-embedded", "--output", f"/work/{rel_out}/diff-bison-yacc.json"])

def run_job(item):
    if isinstance(item, tuple):
        cmd, extra_env = item
        subprocess.run(cmd, check=True, env=dict(os.environ, **extra_env))
    else:
        subprocess.run(item, check=True)

with ThreadPoolExecutor(max_workers=6) as pool:
    for fut in [pool.submit(run_job, cmd) for cmd in jobs]:
        fut.result()

# Run util-linux-small-13 sequentially so upstream canonical lsns does not race parallel workers in /proc.
for label, udir in (("clang", "/rustbox-util-linux/canonical-clang-compdb"), ("gcc", "/rustbox-util-linux/canonical-gcc-compdb")):
    run_job(["python3", "/work/tests/util-linux-small-13-differential.py", "--canonical-directory", udir, "--hybrid", hybrid, "--output", f"/work/{rel_out}/diff-ul-13-{{label}}.json"])

vg_cases = []
for batch in ("01", "02", "03", "04", "05", "06", "07", "08", "09", "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20", "21", "22", "23"):
    manifest = json.loads(Path(f"/work/batches/coreutils-small-{{batch}}.json").read_text())
    for case in manifest["valgrind_cases"]:
        if case["applet"] == "runcon":
            continue
        vg_cases.append(("coreutils", case))

for case in (
    {{"applet": "line", "arguments": ["--version"], "status": 0}},
    {{"applet": "setpgid", "arguments": ["--version"], "status": 0}},
    {{"applet": "exch", "arguments": ["--version"], "status": 0}},
    {{"applet": "ctrlaltdel", "arguments": [], "status": 0}},
    {{"applet": "setsid", "arguments": ["--version"], "status": 0}},
    {{"applet": "choom", "arguments": ["-p", "1"], "status": 0}},
    {{"applet": "fadvise", "arguments": ["--version"], "status": 0}},
    {{"applet": "colrm", "arguments": [], "status": 0}},
    {{"applet": "mcookie", "arguments": [], "status": 0}},
    {{"applet": "rev", "arguments": [], "status": 0}},
    {{"applet": "pivot_root", "arguments": ["--version"], "status": 0}},
    {{"applet": "delpart", "arguments": ["--version"], "status": 0}},
    {{"applet": "addpart", "arguments": ["--version"], "status": 0}},
    {{"applet": "findfs", "arguments": ["not-a-tag"], "status": 0}},
    {{"applet": "nologin", "arguments": ["-V"], "status": 1}},
    {{"applet": "resizepart", "arguments": ["--version"], "status": 0}},
    {{"applet": "mkfs", "arguments": ["-V"], "status": 0}},
    {{"applet": "fsfreeze", "arguments": ["--version"], "status": 0}},
    {{"applet": "isosize", "arguments": ["--version"], "status": 0}},
    {{"applet": "mesg", "arguments": ["--version"], "status": 0}},
    {{"applet": "swaplabel", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsirq", "arguments": ["--version"], "status": 0}},
    {{"applet": "newgrp", "arguments": ["--version"], "status": 0}},
    {{"applet": "uuidgen", "arguments": ["--sha1", "--namespace", "@dns", "--name", "rustbox"], "status": 0}},
    {{"applet": "switch_root", "arguments": ["--version"], "status": 0}},
    {{"applet": "raw", "arguments": ["--version"], "status": 0}},
    {{"applet": "renice", "arguments": ["--version"], "status": 0}},
    {{"applet": "ionice", "arguments": ["--version"], "status": 0}},
    {{"applet": "fdformat", "arguments": ["--version"], "status": 0}},
    {{"applet": "copyfilerange", "arguments": ["--version"], "status": 0}},
    {{"applet": "taskset", "arguments": ["--version"], "status": 0}},
    {{"applet": "mountpoint", "arguments": ["/"], "status": 0}},
    {{"applet": "chsh", "arguments": ["--list-shells"], "status": 0}},
    {{"applet": "waitpid", "arguments": ["--exited", "999999"], "status": 0}},
    {{"applet": "colcrt", "arguments": [], "status": 0}},
    {{"applet": "getino", "arguments": ["--version"], "status": 0}},
    {{"applet": "ipcmk", "arguments": ["--version"], "status": 0}},
    {{"applet": "bits", "arguments": ["0xeec2"], "status": 0}},
    {{"applet": "swapoff", "arguments": ["--version"], "status": 0}},
    {{"applet": "uclampset", "arguments": ["--version"], "status": 0}},
    {{"applet": "look", "arguments": ["alpha", "left"], "setup": "comm", "status": 0}},
    {{"applet": "pipesz", "arguments": ["--version"], "status": 0}},
    {{"applet": "blkdiscard", "arguments": ["--version"], "status": 0}},
    {{"applet": "tunelp", "arguments": ["--version"], "status": 0}},
    {{"applet": "rename", "arguments": ["--no-act", "file", "renamed", "file"], "setup": "file", "status": 0}},
    {{"applet": "uuidparse", "arguments": ["550e8400-e29b-41d4-a716-446655440000"], "status": 0}},
    {{"applet": "utmpdump", "arguments": ["file"], "setup": "file", "status": 0}},
    {{"applet": "scriptlive", "arguments": ["--version"], "status": 0}},
    {{"applet": "vipw", "arguments": ["--version"], "status": 0}},
    {{"applet": "coresched", "arguments": ["--version"], "status": 0}},
    {{"applet": "chcpu", "arguments": ["--version"], "status": 0}},
    {{"applet": "namei", "arguments": ["--modes", "file"], "setup": "file", "status": 0}},
    {{"applet": "wall", "arguments": ["--version"], "status": 0}},
    {{"applet": "readprofile", "arguments": ["--version"], "status": 0}},
    {{"applet": "scriptreplay", "arguments": ["--version"], "status": 0}},
    {{"applet": "blkpr", "arguments": ["--version"], "status": 0}},
    {{"applet": "ldattach", "arguments": ["--version"], "status": 0}},
    {{"applet": "blockdev", "arguments": ["--version"], "status": 0}},
    {{"applet": "flock", "arguments": ["file", "/bin/true"], "setup": "file", "status": 0}},
    {{"applet": "mkfs.bfs", "arguments": ["--version"], "status": 0}},
    {{"applet": "write", "arguments": ["--version"], "status": 0}},
    {{"applet": "getopt", "arguments": ["-o", "ab:", "--", "-a", "-b", "val", "tail"], "status": 0}},
    {{"applet": "fallocate", "arguments": ["--length", "4096", "file"], "setup": "file", "status": 0}},
    {{"applet": "chrt", "arguments": ["--pid", "1"], "status": 0}},
    {{"applet": "fincore", "arguments": ["--version"], "status": 0}},
    {{"applet": "whereis", "arguments": ["sh"], "status": 0}},
    {{"applet": "col", "arguments": [], "status": 0}},
    {{"applet": "chmem", "arguments": ["--version"], "status": 0}},
    {{"applet": "rfkill", "arguments": ["--version"], "status": 0}},
    {{"applet": "setarch", "arguments": ["--list"], "status": 0}},
    {{"applet": "linux32", "arguments": ["/bin/true"], "status": 0}},
    {{"applet": "linux64", "arguments": ["/bin/true"], "status": 0}},
    {{"applet": "uname26", "arguments": ["/bin/true"], "status": 0}},
    {{"applet": "i386", "arguments": ["/bin/true"], "status": 0}},
    {{"applet": "x86_64", "arguments": ["/bin/true"], "status": 0}},
    {{"applet": "ia64", "arguments": ["--version"], "status": 0}},
    {{"applet": "mips", "arguments": ["--version"], "status": 0}},
    {{"applet": "mips32", "arguments": ["--version"], "status": 0}},
    {{"applet": "mips64", "arguments": ["--version"], "status": 0}},
    {{"applet": "parisc", "arguments": ["--version"], "status": 0}},
    {{"applet": "parisc32", "arguments": ["--version"], "status": 0}},
    {{"applet": "parisc64", "arguments": ["--version"], "status": 0}},
    {{"applet": "ppc", "arguments": ["--version"], "status": 0}},
    {{"applet": "ppc32", "arguments": ["--version"], "status": 0}},
    {{"applet": "ppc64", "arguments": ["--version"], "status": 0}},
    {{"applet": "s390", "arguments": ["--version"], "status": 0}},
    {{"applet": "s390x", "arguments": ["--version"], "status": 0}},
    {{"applet": "sparc", "arguments": ["--version"], "status": 0}},
    {{"applet": "sparc32", "arguments": ["--version"], "status": 0}},
    {{"applet": "sparc32bash", "arguments": ["--version"], "status": 1}},
    {{"applet": "sparc64", "arguments": ["--version"], "status": 0}},
    {{"applet": "blkzone", "arguments": ["--version"], "status": 0}},
    {{"applet": "ipcrm", "arguments": ["--version"], "status": 0}},
    {{"applet": "fstrim", "arguments": ["--version"], "status": 0}},
    {{"applet": "prlimit", "arguments": ["--pid", "1", "--nofile"], "status": 0}},
    {{"applet": "fsck.cramfs", "arguments": ["--version"], "status": 0}},
    {{"applet": "mkfs.cramfs", "arguments": ["--version"], "status": 0}},
    {{"applet": "util-linux-kill", "arguments": ["--table"], "status": 0}},
    {{"applet": "rtcwake", "arguments": ["--version"], "status": 0}},
    {{"applet": "wdctl", "arguments": ["--version"], "status": 0}},
    {{"applet": "ul", "arguments": [], "status": 0}},
    {{"applet": "enosys", "arguments": ["--list-ioctl"], "status": 0}},
    {{"applet": "ipcs", "arguments": ["--version"], "status": 0}},
    {{"applet": "last", "arguments": ["--version"], "status": 0}},
    {{"applet": "lastb", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsclocks", "arguments": ["--no-discover-dynamic", "--no-discover-rtc", "--output", "TYPE,ID"], "status": 0}},
    {{"applet": "lslocks", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsmem", "arguments": ["--version"], "status": 0}},
    {{"applet": "mkfs.minix", "arguments": ["--version"], "status": 0}},
    {{"applet": "mkswap", "arguments": ["--version"], "status": 0}},
    {{"applet": "setterm", "arguments": ["--term", "xterm", "--linewrap", "off"], "status": 0}},
    {{"applet": "uuidd", "arguments": ["--version"], "status": 0}},
    {{"applet": "blkid", "arguments": ["-k"], "status": 0}},
    {{"applet": "column", "arguments": ["--version"], "status": 0}},
    {{"applet": "eject", "arguments": ["--default"], "status": 0}},
    {{"applet": "logger", "arguments": ["--version"], "status": 0}},
    {{"applet": "losetup", "arguments": ["--list", "--noheadings", "--output", "NAME"], "status": 0}},
    {{"applet": "nsenter", "arguments": ["--version"], "status": 0}},
    {{"applet": "partx", "arguments": ["--list-types"], "status": 0}},
    {{"applet": "setpriv", "arguments": ["--list-caps"], "status": 0}},
    {{"applet": "wipefs", "arguments": ["--no-act", "file"], "setup": "file", "status": 0}},
    {{"applet": "zramctl", "arguments": ["--output", "NAME,DISKSIZE", "--noheadings"], "status": 0}},
    {{"applet": "cal", "arguments": ["1", "2000"], "status": 0}},
    {{"applet": "dmesg", "arguments": ["--version"], "status": 0}},
    {{"applet": "fsck.minix", "arguments": ["--version"], "status": 0}},
    {{"applet": "hardlink", "arguments": ["--version"], "status": 0}},
    {{"applet": "irqtop", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsipc", "arguments": ["--version"], "status": 0}},
    {{"applet": "more", "arguments": ["--version"], "status": 0}},
    {{"applet": "mount", "arguments": ["--version"], "status": 0}},
    {{"applet": "pg", "arguments": ["--version"], "status": 0}},
    {{"applet": "umount", "arguments": ["--version"], "status": 0}},
    {{"applet": "chfn", "arguments": ["--version"], "status": 0}},
    {{"applet": "fsck", "arguments": ["--version"], "status": 0}},
    {{"applet": "hexdump", "arguments": ["--version"], "status": 0}},
    {{"applet": "hwclock", "arguments": ["--predict", "--date", "2020-01-02 03:04:05"], "status": 0}},
    {{"applet": "lscpu", "arguments": ["--version"], "status": 0}},
    {{"applet": "lslogins", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsns", "arguments": ["--version"], "status": 0}},
    {{"applet": "script", "arguments": ["--version"], "status": 0}},
    {{"applet": "swapon", "arguments": ["--show"], "status": 0}},
    {{"applet": "unshare", "arguments": ["--version"], "status": 0}},
    {{"applet": "agetty", "arguments": ["--version"], "status": 0}},
    {{"applet": "cfdisk", "arguments": ["--version"], "status": 0}},
    {{"applet": "fdisk", "arguments": ["--version"], "status": 0}},
    {{"applet": "findmnt", "arguments": ["--list-columns"], "status": 0}},
    {{"applet": "login", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsblk", "arguments": ["--list-columns"], "status": 0}},
    {{"applet": "lsfd", "arguments": ["--list-columns"], "status": 0}},
    {{"applet": "runuser", "arguments": ["--version"], "status": 0}},
    {{"applet": "sfdisk", "arguments": ["--list-types"], "status": 0}},
    {{"applet": "su", "arguments": ["--version"], "status": 0}},
    {{"applet": "sulogin", "arguments": ["--version"], "status": 0}},
    {{"applet": "vigr", "arguments": ["--version"], "status": 0}},
    {{"applet": "attr", "arguments": ["-s", "k", "-V", "v", "file"], "status": 0, "setup": "file"}},
    {{"applet": "getfattr", "arguments": ["--version"], "status": 0}},
    {{"applet": "setfattr", "arguments": ["--version"], "status": 0}},
    {{"applet": "chacl", "arguments": ["-l", "file"], "status": 0, "setup": "file"}},
    {{"applet": "getfacl", "arguments": ["--version"], "status": 0}},
    {{"applet": "setfacl", "arguments": ["--version"], "status": 0}},
    {{"applet": "pkgconf", "arguments": ["--version"], "status": 0}},
    {{"applet": "pkg-config", "arguments": ["--version"], "status": 0}},
    {{"applet": "bomtool", "arguments": ["--version"], "status": 0}},
    {{"applet": "pccritic", "arguments": ["--version"], "status": 0}},
    {{"applet": "spdxtool", "arguments": ["--version"], "status": 0}},
    {{"applet": "kmod", "arguments": ["--version"], "status": 0}},
    {{"applet": "depmod", "arguments": ["--version"], "status": 0}},
    {{"applet": "insmod", "arguments": ["--version"], "status": 0}},
    {{"applet": "lsmod", "arguments": [], "status": 0}},
    {{"applet": "modinfo", "arguments": ["--version"], "status": 0}},
    {{"applet": "modprobe", "arguments": ["--version"], "status": 0}},
    {{"applet": "rmmod", "arguments": ["--version"], "status": 0}},
    {{"applet": "sed", "arguments": ["--version"], "status": 0}},
    {{"applet": "grep", "arguments": ["--version"], "status": 0}},
    {{"applet": "egrep", "arguments": ["--version"], "status": 0}},
    {{"applet": "fgrep", "arguments": ["--version"], "status": 0}},
    {{"applet": "cmp", "arguments": ["--version"], "status": 0}},
    {{"applet": "diff", "arguments": ["--version"], "status": 0}},
    {{"applet": "diff3", "arguments": ["--version"], "status": 0}},
    {{"applet": "sdiff", "arguments": ["--version"], "status": 0}},
    {{"applet": "patch", "arguments": ["--version"], "status": 0}},
    {{"applet": "less", "arguments": ["--version"], "status": 0}},
    {{"applet": "lessecho", "arguments": ["-a", "alpha"], "status": 0}},
    {{"applet": "free", "arguments": ["--version"], "status": 0}},
    {{"applet": "hugetop", "arguments": ["--version"], "status": 0}},
    {{"applet": "procps-kill", "arguments": ["--version"], "status": 0}},
    {{"applet": "pgrep", "arguments": ["--version"], "status": 0}},
    {{"applet": "pidof", "arguments": ["--version"], "status": 0}},
    {{"applet": "pidwait", "arguments": ["--version"], "status": 0}},
    {{"applet": "pkill", "arguments": ["--version"], "status": 0}},
    {{"applet": "pmap", "arguments": ["--version"], "status": 0}},
    {{"applet": "ps", "arguments": ["--version"], "status": 0}},
    {{"applet": "pwdx", "arguments": ["--version"], "status": 0}},
    {{"applet": "skill", "arguments": ["--version"], "status": 0}},
    {{"applet": "slabtop", "arguments": ["--version"], "status": 0}},
    {{"applet": "snice", "arguments": ["--version"], "status": 0}},
    {{"applet": "sysctl", "arguments": ["--version"], "status": 0}},
    {{"applet": "tload", "arguments": ["--version"], "status": 0}},
    {{"applet": "top", "arguments": ["--version"], "status": 0}},
    {{"applet": "procps-uptime", "arguments": ["--version"], "status": 0}},
    {{"applet": "vmstat", "arguments": ["--version"], "status": 0}},
    {{"applet": "w", "arguments": ["--version"], "status": 0}},
    {{"applet": "watch", "arguments": ["--version"], "status": 0}},
    {{"applet": "chage", "arguments": ["--help"], "status": 0}},
    {{"applet": "shadow-chfn", "arguments": ["--help"], "status": 0}},
    {{"applet": "chgpasswd", "arguments": ["--help"], "status": 0}},
    {{"applet": "chpasswd", "arguments": ["--help"], "status": 0}},
    {{"applet": "shadow-chsh", "arguments": ["--help"], "status": 0}},
    {{"applet": "faillog", "arguments": ["--help"], "status": 0}},
    {{"applet": "getsubids", "arguments": ["--help"], "status": 1}},
    {{"applet": "gpasswd", "arguments": ["--help"], "status": 0}},
    {{"applet": "groupadd", "arguments": ["--help"], "status": 0}},
    {{"applet": "groupdel", "arguments": ["--help"], "status": 0}},
    {{"applet": "groupmod", "arguments": ["--help"], "status": 0}},
    {{"applet": "grpck", "arguments": ["--help"], "status": 0}},
    {{"applet": "grpconv", "arguments": ["--help"], "status": 0}},
    {{"applet": "grpunconv", "arguments": ["--help"], "status": 0}},
    {{"applet": "lastlog", "arguments": ["--help"], "status": 0}},
    {{"applet": "shadow-login", "arguments": ["--help"], "status": 1}},
    {{"applet": "newgidmap", "arguments": ["--help"], "status": 1}},
    {{"applet": "shadow-newgrp", "arguments": ["--help"], "status": 1}},
    {{"applet": "newuidmap", "arguments": ["--help"], "status": 1}},
    {{"applet": "newusers", "arguments": ["--help"], "status": 0}},
    {{"applet": "shadow-nologin", "arguments": ["--help"], "status": 1}},
    {{"applet": "passwd", "arguments": ["--help"], "status": 0}},
    {{"applet": "pwck", "arguments": ["--help"], "status": 0}},
    {{"applet": "pwconv", "arguments": ["--help"], "status": 0}},
    {{"applet": "pwunconv", "arguments": ["--help"], "status": 0}},
    {{"applet": "shadow-su", "arguments": ["--help"], "status": 0}},
    {{"applet": "useradd", "arguments": ["--help"], "status": 0}},
    {{"applet": "userdel", "arguments": ["--help"], "status": 0}},
    {{"applet": "usermod", "arguments": ["--help"], "status": 0}},
    {{"applet": "shadow-vipw", "arguments": ["--help"], "status": 0}},
    {{"applet": "sg", "arguments": ["--help"], "status": 1}},
    {{"applet": "shadow-vigr", "arguments": ["--help"], "status": 0}},
    {{"applet": "m4", "arguments": ["--version"], "status": 0}},
    {{"applet": "bc", "arguments": ["--version"], "status": 0}},
    {{"applet": "dc", "arguments": ["--version"], "status": 0}},
    {{"applet": "find", "arguments": ["--version"], "status": 0}},
    {{"applet": "xargs", "arguments": ["--version"], "status": 0}},
    {{"applet": "locate", "arguments": ["--version"], "status": 0}},
    {{"applet": "updatedb", "arguments": ["--version"], "status": 0}},
    {{"applet": "ncursesw6-config", "arguments": ["--version"], "status": 0}},
    {{"applet": "captoinfo", "arguments": ["-V"], "status": 0}},
    {{"applet": "clear", "arguments": ["-V"], "status": 0}},
    {{"applet": "infocmp", "arguments": ["-V"], "status": 0}},
    {{"applet": "infotocap", "arguments": ["-V"], "status": 0}},
    {{"applet": "reset", "arguments": ["-V"], "status": 0}},
    {{"applet": "tabs", "arguments": ["-V"], "status": 0}},
    {{"applet": "tic", "arguments": ["-V"], "status": 0}},
    {{"applet": "toe", "arguments": ["-V"], "status": 0}},
    {{"applet": "tput", "arguments": ["-V"], "status": 0}},
    {{"applet": "tset", "arguments": ["-V"], "status": 0}},
    {{"applet": "awk", "arguments": ["--version"], "status": 0}},
    {{"applet": "curl", "arguments": ["--version"], "status": 0}},
    {{"applet": "curl-config", "arguments": ["--version"], "status": 0}},
    {{"applet": "gawk", "arguments": ["--version"], "status": 0}},
    {{"applet": "gawkbug", "arguments": ["--version"], "status": 0}},
    {{"applet": "rmt", "arguments": [], "status": 0}},
    {{"applet": "tar", "arguments": ["--version"], "status": 0}},
    {{"applet": "dnsdomainname", "arguments": ["--version"], "status": 0}},
    {{"applet": "ftp", "arguments": ["--version"], "status": 0}},
    {{"applet": "ftpd", "arguments": ["--version"], "status": 0}},
    {{"applet": "ifconfig", "arguments": ["--version"], "status": 0}},
    {{"applet": "inetd", "arguments": ["--version"], "status": 0}},
    {{"applet": "inetutils-hostname", "arguments": ["--version"], "status": 0}},
    {{"applet": "inetutils-logger", "arguments": ["--version"], "status": 0}},
    {{"applet": "ping", "arguments": ["--version"], "status": 0}},
    {{"applet": "ping6", "arguments": ["--version"], "status": 0}},
    {{"applet": "rcp", "arguments": ["--version"], "status": 0}},
    {{"applet": "rexec", "arguments": ["--version"], "status": 0}},
    {{"applet": "rexecd", "arguments": ["--version"], "status": 0}},
    {{"applet": "rlogin", "arguments": ["--version"], "status": 0}},
    {{"applet": "rlogind", "arguments": ["--version"], "status": 0}},
    {{"applet": "rsh", "arguments": ["--version"], "status": 0}},
    {{"applet": "rshd", "arguments": ["--version"], "status": 0}},
    {{"applet": "syslogd", "arguments": ["--version"], "status": 0}},
    {{"applet": "talk", "arguments": ["--version"], "status": 0}},
    {{"applet": "talkd", "arguments": ["--version"], "status": 0}},
    {{"applet": "telnet", "arguments": ["--version"], "status": 0}},
    {{"applet": "telnetd", "arguments": ["--version"], "status": 0}},
    {{"applet": "tftp", "arguments": ["--version"], "status": 0}},
    {{"applet": "tftpd", "arguments": ["--version"], "status": 0}},
    {{"applet": "traceroute", "arguments": ["--version"], "status": 0}},
    {{"applet": "uucpd", "arguments": ["--version"], "status": 0}},
    {{"applet": "whois", "arguments": ["--version"], "status": 0}},
    {{"applet": "arpd", "arguments": ["-V"], "status": 1}},
    {{"applet": "bridge", "arguments": ["-V"], "status": 0}},
    {{"applet": "ctstat", "arguments": ["-h"], "status": 0}},
    {{"applet": "dcb", "arguments": ["-V"], "status": 0}},
    {{"applet": "devlink", "arguments": ["-V"], "status": 0}},
    {{"applet": "dpll", "arguments": ["-V"], "status": 0}},
    {{"applet": "genl", "arguments": ["-V"], "status": 0}},
    {{"applet": "ifstat", "arguments": ["-V"], "status": 0}},
    {{"applet": "ip", "arguments": ["-V"], "status": 0}},
    {{"applet": "lnstat", "arguments": ["-h"], "status": 0}},
    {{"applet": "netshaper", "arguments": ["-V"], "status": 0}},
    {{"applet": "nstat", "arguments": ["-V"], "status": 0}},
    {{"applet": "rdma", "arguments": ["-V"], "status": 0}},
    {{"applet": "rtacct", "arguments": ["-V"], "status": 0}},
    {{"applet": "rtmon", "arguments": ["-V"], "status": 0}},
    {{"applet": "rtstat", "arguments": ["-h"], "status": 0}},
    {{"applet": "ss", "arguments": ["-V"], "status": 0}},
    {{"applet": "tc", "arguments": ["-V"], "status": 0}},
    {{"applet": "tipc", "arguments": ["-V"], "status": 1}},
    {{"applet": "vdpa", "arguments": ["-V"], "status": 0}},
    {{"applet": "routel", "arguments": ["-h"], "status": 64}},
    {{"applet": "file", "arguments": ["--version"], "status": 0}},
    {{"applet": "badblocks", "arguments": ["--help"], "status": 1}},
    {{"applet": "chattr", "arguments": ["--help"], "status": 1}},
    {{"applet": "compile_et", "arguments": ["--help"], "status": 1}},
    {{"applet": "debugfs", "arguments": ["--help"], "status": 1}},
    {{"applet": "dumpe2fs", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2freefrag", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2fsck", "arguments": ["--help"], "status": 16}},
    {{"applet": "e2image", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2initrd_helper", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2label", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2mmpstatus", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2scrub", "arguments": ["--help"], "status": 2}},
    {{"applet": "e2scrub_all", "arguments": ["--help"], "status": 2}},
    {{"applet": "e2undo", "arguments": ["--help"], "status": 1}},
    {{"applet": "e4crypt", "arguments": ["--help"], "status": 0}},
    {{"applet": "e4defrag", "arguments": ["--help"], "status": 1}},
    {{"applet": "filefrag", "arguments": ["--help"], "status": 1}},
    {{"applet": "e2fsprogs-fsck", "arguments": ["--help"], "status": 0}},
    {{"applet": "fsck.ext2", "arguments": ["--help"], "status": 16}},
    {{"applet": "fsck.ext3", "arguments": ["--help"], "status": 16}},
    {{"applet": "fsck.ext4", "arguments": ["--help"], "status": 16}},
    {{"applet": "fuse2fs", "arguments": ["--help"], "status": 1}},
    {{"applet": "logsave", "arguments": ["--help"], "status": 1}},
    {{"applet": "lsattr", "arguments": ["--help"], "status": 1}},
    {{"applet": "mk_cmds", "arguments": ["--help"], "status": 1}},
    {{"applet": "mke2fs", "arguments": ["--help"], "status": 1}},
    {{"applet": "mkfs.ext2", "arguments": ["--help"], "status": 1}},
    {{"applet": "mkfs.ext3", "arguments": ["--help"], "status": 1}},
    {{"applet": "mkfs.ext4", "arguments": ["--help"], "status": 1}},
    {{"applet": "mklost+found", "arguments": ["--help"], "status": 1}},
    {{"applet": "resize2fs", "arguments": ["--help"], "status": 1}},
    {{"applet": "tune2fs", "arguments": ["--help"], "status": 1}},
    {{"applet": "lz4", "arguments": ["--version"], "status": 0}},
    {{"applet": "gzip", "arguments": ["--version"], "status": 0}},
    {{"applet": "zstd", "arguments": ["--version"], "status": 0}},
    {{"applet": "xz", "arguments": ["--version"], "status": 0}},
    {{"applet": "xzdec", "arguments": ["--version"], "status": 0}},
    {{"applet": "lzmainfo", "arguments": ["--version"], "status": 0}},
    {{"applet": "flex", "arguments": ["--version"], "status": 0}},
    {{"applet": "flex++", "arguments": ["--version"], "status": 0}},
    {{"applet": "lex", "arguments": ["--version"], "status": 0}},
    {{"applet": "bison", "arguments": ["--version"], "status": 0}},
    {{"applet": "yacc", "arguments": ["--version"], "status": 0}},
):
    vg_cases.append(("ul", case))

with tempfile.TemporaryDirectory() as td:
    td_path = Path(td)

    def run_vg(item):
        idx, (pkg, case) = item
        case_dir = td_path / f"case-{{idx}}"
        case_dir.mkdir()
        setup = case.get("setup")
        if setup == "link":
            (case_dir / "source").write_bytes(b"payload")
        elif setup == "unlink":
            (case_dir / "victim").write_bytes(b"payload")
        elif setup == "file":
            (case_dir / "file").write_bytes(b"payload")
        elif setup == "comm":
            (case_dir / "left").write_bytes(b"alpha\\ncommon\\n")
            (case_dir / "right").write_bytes(b"beta\\ncommon\\n")
        vg_log = case_dir / "valgrind.log"
        prog_args = [f"--coreutils-prog={{case['applet']}}", *case["arguments"]] if pkg == "coreutils" else [case["applet"], *case["arguments"]]
        cmd = [
            "valgrind", "--error-exitcode=99", "--leak-check=full", "--show-leak-kinds=all",
            f"--log-file={{vg_log}}",
            hybrid, *prog_args
        ]
        res = subprocess.run(
            cmd,
            cwd=case_dir,
            env=dict(os.environ, ENV_TEST="1"),
            stdin=subprocess.DEVNULL,
            capture_output=True,
        )
        if res.returncode != case["status"]:
            raise AssertionError((case, res.returncode, res.stderr, vg_log.read_text(errors="replace")))
        vg_text = vg_log.read_text(errors="replace")
        if "ERROR SUMMARY:" in vg_text and "ERROR SUMMARY: 0 errors" not in vg_text:
            raise AssertionError((case, "valgrind errors", vg_text))
        for kind in ("definitely lost:", "indirectly lost:", "possibly lost:"):
            for line in vg_text.splitlines():
                if kind in line and f"{{kind}} 0 bytes" not in line:
                    raise AssertionError((case, kind, line))

    with ThreadPoolExecutor(max_workers=6) as pool:
        for fut in [pool.submit(run_vg, item) for item in enumerate(vg_cases)]:
            fut.result()

    passed = len(vg_cases)
Path("/work/{rel_out}/valgrind.json").write_text(json.dumps({{"cases": passed, "passed": passed}}, indent=2) + "\\n")
print("Valgrind:", json.dumps({{"cases": passed, "passed": passed}}))
PY
"""
    run_in_container(container_script)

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

    summary = {
        "audit": audit,
        "freestanding_no_std_static_elf": True,
        "dt_needed": [],
        "true_false_clang": json.loads((out_dir / "diff-tf-clang.json").read_text()),
        "true_false_gcc": json.loads((out_dir / "diff-tf-gcc.json").read_text()),
        "batch_01_clang": json.loads((out_dir / "diff-01-clang.json").read_text()),
        "batch_01_gcc": json.loads((out_dir / "diff-01-gcc.json").read_text()),
        "batch_02_clang": json.loads((out_dir / "diff-02-clang.json").read_text()),
        "batch_02_gcc": json.loads((out_dir / "diff-02-gcc.json").read_text()),
        "batch_03_clang": json.loads((out_dir / "diff-03-clang.json").read_text()),
        "batch_03_gcc": json.loads((out_dir / "diff-03-gcc.json").read_text()),
        "batch_04_clang": json.loads((out_dir / "diff-04-clang.json").read_text()),
        "batch_04_gcc": json.loads((out_dir / "diff-04-gcc.json").read_text()),
        "batch_05_clang": json.loads((out_dir / "diff-05-clang.json").read_text()),
        "batch_05_gcc": json.loads((out_dir / "diff-05-gcc.json").read_text()),
        "batch_06_clang": json.loads((out_dir / "diff-06-clang.json").read_text()),
        "batch_06_gcc": json.loads((out_dir / "diff-06-gcc.json").read_text()),
        "batch_07_clang": json.loads((out_dir / "diff-07-clang.json").read_text()),
        "batch_07_gcc": json.loads((out_dir / "diff-07-gcc.json").read_text()),
        "batch_08_clang": json.loads((out_dir / "diff-08-clang.json").read_text()),
        "batch_08_gcc": json.loads((out_dir / "diff-08-gcc.json").read_text()),
        "batch_09_clang": json.loads((out_dir / "diff-09-clang.json").read_text()),
        "batch_09_gcc": json.loads((out_dir / "diff-09-gcc.json").read_text()),
        "batch_10_clang": json.loads((out_dir / "diff-10-clang.json").read_text()),
        "batch_10_gcc": json.loads((out_dir / "diff-10-gcc.json").read_text()),
        "batch_11_clang": json.loads((out_dir / "diff-11-clang.json").read_text()),
        "batch_11_gcc": json.loads((out_dir / "diff-11-gcc.json").read_text()),
        "batch_12_clang": json.loads((out_dir / "diff-12-clang.json").read_text()),
        "batch_12_gcc": json.loads((out_dir / "diff-12-gcc.json").read_text()),
        "batch_13_clang": json.loads((out_dir / "diff-13-clang.json").read_text()),
        "batch_13_gcc": json.loads((out_dir / "diff-13-gcc.json").read_text()),
        "batch_14_clang": json.loads((out_dir / "diff-14-clang.json").read_text()),
        "batch_14_gcc": json.loads((out_dir / "diff-14-gcc.json").read_text()),
        "batch_15_clang": json.loads((out_dir / "diff-15-clang.json").read_text()),
        "batch_15_gcc": json.loads((out_dir / "diff-15-gcc.json").read_text()),
        "batch_16_clang": json.loads((out_dir / "diff-16-clang.json").read_text()),
        "batch_16_gcc": json.loads((out_dir / "diff-16-gcc.json").read_text()),
        "batch_17_clang": json.loads((out_dir / "diff-17-clang.json").read_text()),
        "batch_17_gcc": json.loads((out_dir / "diff-17-gcc.json").read_text()),
        "batch_18_clang": json.loads((out_dir / "diff-18-clang.json").read_text()),
        "batch_18_gcc": json.loads((out_dir / "diff-18-gcc.json").read_text()),
        "batch_19_clang": json.loads((out_dir / "diff-19-clang.json").read_text()),
        "batch_19_gcc": json.loads((out_dir / "diff-19-gcc.json").read_text()),
        "batch_20_clang": json.loads((out_dir / "diff-20-clang.json").read_text()),
        "batch_20_gcc": json.loads((out_dir / "diff-20-gcc.json").read_text()),
        "batch_21_clang": json.loads((out_dir / "diff-21-clang.json").read_text()),
        "batch_21_gcc": json.loads((out_dir / "diff-21-gcc.json").read_text()),
        "batch_22_clang": json.loads((out_dir / "diff-22-clang.json").read_text()),
        "batch_22_gcc": json.loads((out_dir / "diff-22-gcc.json").read_text()),
        "batch_23_clang": json.loads((out_dir / "diff-23-clang.json").read_text()),
        "batch_23_gcc": json.loads((out_dir / "diff-23-gcc.json").read_text()),
        "util_linux_01_clang": json.loads((out_dir / "diff-ul-01-clang.json").read_text()),
        "util_linux_01_gcc": json.loads((out_dir / "diff-ul-01-gcc.json").read_text()),
        "util_linux_02_clang": json.loads((out_dir / "diff-ul-02-clang.json").read_text()),
        "util_linux_02_gcc": json.loads((out_dir / "diff-ul-02-gcc.json").read_text()),
        "util_linux_03_clang": json.loads((out_dir / "diff-ul-03-clang.json").read_text()),
        "util_linux_03_gcc": json.loads((out_dir / "diff-ul-03-gcc.json").read_text()),
        "util_linux_04_clang": json.loads((out_dir / "diff-ul-04-clang.json").read_text()),
        "util_linux_04_gcc": json.loads((out_dir / "diff-ul-04-gcc.json").read_text()),
        "util_linux_05_clang": json.loads((out_dir / "diff-ul-05-clang.json").read_text()),
        "util_linux_05_gcc": json.loads((out_dir / "diff-ul-05-gcc.json").read_text()),
        "util_linux_06_clang": json.loads((out_dir / "diff-ul-06-clang.json").read_text()),
        "util_linux_06_gcc": json.loads((out_dir / "diff-ul-06-gcc.json").read_text()),
        "util_linux_07_clang": json.loads((out_dir / "diff-ul-07-clang.json").read_text()),
        "util_linux_07_gcc": json.loads((out_dir / "diff-ul-07-gcc.json").read_text()),
        "util_linux_08_clang": json.loads((out_dir / "diff-ul-08-clang.json").read_text()),
        "util_linux_08_gcc": json.loads((out_dir / "diff-ul-08-gcc.json").read_text()),
        "util_linux_09_clang": json.loads((out_dir / "diff-ul-09-clang.json").read_text()),
        "util_linux_09_gcc": json.loads((out_dir / "diff-ul-09-gcc.json").read_text()),
        "util_linux_10_clang": json.loads((out_dir / "diff-ul-10-clang.json").read_text()),
        "util_linux_10_gcc": json.loads((out_dir / "diff-ul-10-gcc.json").read_text()),
        "util_linux_11_clang": json.loads((out_dir / "diff-ul-11-clang.json").read_text()),
        "util_linux_11_gcc": json.loads((out_dir / "diff-ul-11-gcc.json").read_text()),
        "util_linux_12_clang": json.loads((out_dir / "diff-ul-12-clang.json").read_text()),
        "util_linux_12_gcc": json.loads((out_dir / "diff-ul-12-gcc.json").read_text()),
        "util_linux_13_clang": json.loads((out_dir / "diff-ul-13-clang.json").read_text()),
        "util_linux_13_gcc": json.loads((out_dir / "diff-ul-13-gcc.json").read_text()),
        "util_linux_14_clang": json.loads((out_dir / "diff-ul-14-clang.json").read_text()),
        "util_linux_14_gcc": json.loads((out_dir / "diff-ul-14-gcc.json").read_text()),
        "attr_clang": json.loads((out_dir / "diff-attr-clang.json").read_text()),
        "attr_gcc": json.loads((out_dir / "diff-attr-gcc.json").read_text()),
        "acl_clang": json.loads((out_dir / "diff-acl-clang.json").read_text()),
        "acl_gcc": json.loads((out_dir / "diff-acl-gcc.json").read_text()),
        "pkgconf_clang": _norm(json.loads((out_dir / "diff-pkgconf-clang.json").read_text())),
        "pkgconf_gcc": _norm(json.loads((out_dir / "diff-pkgconf-gcc.json").read_text())),
        "kmod_clang": json.loads((out_dir / "diff-kmod-clang.json").read_text()),
        "kmod_gcc": json.loads((out_dir / "diff-kmod-gcc.json").read_text()),
        "sed_clang": _norm(json.loads((out_dir / "diff-sed-clang.json").read_text())),
        "sed_gcc": _norm(json.loads((out_dir / "diff-sed-gcc.json").read_text())),
        "grep_clang": _norm(json.loads((out_dir / "diff-grep-clang.json").read_text())),
        "grep_gcc": _norm(json.loads((out_dir / "diff-grep-gcc.json").read_text())),
        "grep_alias_clang": _norm(json.loads((out_dir / "diff-grep-alias-clang.json").read_text())),
        "grep_alias_gcc": _norm(json.loads((out_dir / "diff-grep-alias-gcc.json").read_text())),
        "diffutils_clang": _norm(json.loads((out_dir / "diff-diffutils-clang.json").read_text())),
        "diffutils_gcc": _norm(json.loads((out_dir / "diff-diffutils-gcc.json").read_text())),
        "patch_clang": _norm(json.loads((out_dir / "diff-patch-clang.json").read_text())),
        "patch_gcc": _norm(json.loads((out_dir / "diff-patch-gcc.json").read_text())),
        "less_clang": json.loads((out_dir / "diff-less-clang.json").read_text()),
        "less_gcc": json.loads((out_dir / "diff-less-gcc.json").read_text()),
        "procps_clang": json.loads((out_dir / "diff-procps-clang.json").read_text()),
        "procps_gcc": json.loads((out_dir / "diff-procps-gcc.json").read_text()),
        "shadow_clang": json.loads((out_dir / "diff-shadow-clang.json").read_text()),
        "shadow_gcc": json.loads((out_dir / "diff-shadow-gcc.json").read_text()),
        "m4_clang": _norm(json.loads((out_dir / "diff-m4-clang.json").read_text())),
        "m4_gcc": _norm(json.loads((out_dir / "diff-m4-gcc.json").read_text())),
        "bc_clang": json.loads((out_dir / "diff-bc-clang.json").read_text()),
        "bc_gcc": json.loads((out_dir / "diff-bc-gcc.json").read_text()),
        "findutils_clang": json.loads((out_dir / "diff-findutils-clang.json").read_text()),
        "findutils_gcc": json.loads((out_dir / "diff-findutils-gcc.json").read_text()),
        "ncurses_clang": json.loads((out_dir / "diff-ncurses-clang.json").read_text()),
        "ncurses_gcc": json.loads((out_dir / "diff-ncurses-gcc.json").read_text()),
        "curl_clang": json.loads((out_dir / "diff-curl-clang.json").read_text()),
        "curl_gcc": json.loads((out_dir / "diff-curl-gcc.json").read_text()),
        "curl_config": json.loads((out_dir / "diff-curl-config.json").read_text()),
        "tar_clang": json.loads((out_dir / "diff-tar-clang.json").read_text()),
        "tar_gcc": json.loads((out_dir / "diff-tar-gcc.json").read_text()),
        "gawk_clang": json.loads((out_dir / "diff-gawk-clang.json").read_text()),
        "gawk_gcc": json.loads((out_dir / "diff-gawk-gcc.json").read_text()),
        "gawkbug": json.loads((out_dir / "diff-gawkbug.json").read_text()),
        "inetutils_clang": json.loads((out_dir / "diff-inetutils-clang.json").read_text()),
        "inetutils_gcc": json.loads((out_dir / "diff-inetutils-gcc.json").read_text()),
        "iproute2_clang": json.loads((out_dir / "diff-iproute2-clang.json").read_text()),
        "iproute2_gcc": json.loads((out_dir / "diff-iproute2-gcc.json").read_text()),
        "file_clang": _norm(json.loads((out_dir / "diff-file-clang.json").read_text())),
        "file_gcc": _norm(json.loads((out_dir / "diff-file-gcc.json").read_text())),
        "e2fsprogs_clang": json.loads((out_dir / "diff-e2fsprogs-clang.json").read_text()),
        "e2fsprogs_gcc": json.loads((out_dir / "diff-e2fsprogs-gcc.json").read_text()),
        "e2fsprogs_frontends": json.loads((out_dir / "diff-e2fsprogs-frontends.json").read_text()),
        "lz4": json.loads((out_dir / "diff-lz4.json").read_text()),
        "gzip": json.loads((out_dir / "diff-gzip.json").read_text()),
        "zstd": json.loads((out_dir / "diff-zstd.json").read_text()),
        "xz": json.loads((out_dir / "diff-xz.json").read_text()),
        "flex": json.loads((out_dir / "diff-flex.json").read_text()),
        "flex_frontends": json.loads((out_dir / "diff-flex-frontends.json").read_text()),
        "bison": json.loads((out_dir / "diff-bison.json").read_text()),
        "bison_yacc": _norm_yacc(json.loads((out_dir / "diff-bison-yacc.json").read_text())),
        "valgrind": json.loads((out_dir / "valgrind.json").read_text()),
        "stripped_bytes": int((out_dir / "size.txt").read_text().strip()),
    }
    receipt_path = ROOT / "evidence" / "native-wave-498.json"
    receipt_path.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print("SUMMARY:", json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
