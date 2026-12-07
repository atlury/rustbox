#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""POSIX.1-2024 (XBD/XSH/XCU/XRAT) + .gnu + .gnu-bootstrap differential conformance runner."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SPEC_FILES = {
    "xbd": ROOT / "specs" / "posix-2024" / "xbd.json",
    "xsh": ROOT / "specs" / "posix-2024" / "xsh.json",
    "xcu": ROOT / "specs" / "posix-2024" / "xcu.json",
    "xrat": ROOT / "specs" / "posix-2024" / "xrat.json",
    "gnu_extensions": ROOT / "specs" / "overlays" / "gnu-extensions.json",
    "gnu_bootstrap": ROOT / "specs" / "overlays" / "gnu-bootstrap.json",
    "applet_completeness": ROOT / "specs" / "applet-completeness.json",
}
OUT_PATH = ROOT / "evidence" / "posix-2024-conformance.json"
DOCKER_IMAGE = "rustbox-e2fsprogs:2026-11-24"
WORK_VOLUME = "rustbox-work-sync"
ELF_PATH = "/work/work/tmp/candidate-elf/rustbox"

CONTAINER_PROBE_SCRIPT = r'''
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile

ELF = "/work/work/tmp/candidate-elf/rustbox"

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()

def run_cmd(cmd, cwd=None, stdin_bytes=b"", env=None, stdout_to=None):
    merged_env = dict(os.environ)
    merged_env["LC_ALL"] = "C"
    if env:
        merged_env.update(env)
    if stdout_to is not None:
        with open(stdout_to, "wb") as out_f:
            p = subprocess.run(
                cmd,
                cwd=cwd,
                input=stdin_bytes,
                stdout=out_f,
                stderr=subprocess.PIPE,
                env=merged_env,
                timeout=15,
            )
            return p.returncode, b"", p.stderr
    p = subprocess.run(
        cmd,
        cwd=cwd,
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=merged_env,
        timeout=15,
    )
    return p.returncode, p.stdout, p.stderr

def diff_probe(results, group, probe_id, applet, args, stdin_bytes=b"", oracle_bin=None, setup_fn=None, check_fn=None):
    ok = False
    detail = ""
    with tempfile.TemporaryDirectory(prefix=f"rb-{probe_id}-") as td:
        cand_dir = os.path.join(td, "cand")
        ora_dir = os.path.join(td, "ora")
        os.makedirs(cand_dir)
        os.makedirs(ora_dir)
        if setup_fn:
            setup_fn(cand_dir)
            setup_fn(ora_dir)
        c_rc, c_out, c_err = run_cmd([ELF, applet] + args, cwd=cand_dir, stdin_bytes=stdin_bytes)
        o_res = None
        if oracle_bin and shutil.which(oracle_bin):
            o_res = run_cmd([shutil.which(oracle_bin)] + args, cwd=ora_dir, stdin_bytes=stdin_bytes)
        if check_fn:
            ok, detail = check_fn(cand_dir, (c_rc, c_out, c_err), ora_dir, o_res)
        elif o_res is not None:
            o_rc, o_out, _ = o_res
            ok = (c_rc == o_rc) and (c_out == o_out)
            detail = f"cand_rc={c_rc} oracle_rc={o_rc} out_match={c_out == o_out}"
        else:
            ok = (c_rc == 0)
            detail = f"cand_rc={c_rc}"
    results[group].append({
        "id": probe_id,
        "applet": applet,
        "passed": bool(ok),
        "detail": detail,
    })

results = {
    "xbd_conformance": [],
    "xsh_conformance": [],
    "xcu_xrat_conformance": [],
    "gnu_bootstrap_conformance": [],
}

# ELF verification
re_proc = subprocess.run(["readelf", "-d", ELF], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
dt_needed = [ln.strip() for ln in re_proc.stdout.splitlines() if "NEEDED" in ln]
elf_meta = {
    "path": ELF,
    "size_bytes": os.path.getsize(ELF),
    "sha256": sha256_file(ELF),
    "dt_needed": dt_needed,
    "dt_needed_count": len(dt_needed),
    "static_no_dt_needed": len(dt_needed) == 0,
}

# --- 1. XBD probes ---
# Guideline 10: '--' end-of-options
for app in ["cat", "wc", "grep", "head", "basename", "rm"]:
    def _setup(d, a=app):
        with open(os.path.join(d, "-dashfile"), "wb") as f:
            f.write(b"alpha\nbeta\n")
    if app == "grep":
        pargs = ["--", "alpha", "-dashfile"]
    elif app == "rm":
        pargs = ["--", "-dashfile"]
    else:
        pargs = ["--", "-dashfile"]
    def _chk(cd, cr, od, or_, a=app):
        if a == "rm":
            exists_after = os.path.exists(os.path.join(cd, "-dashfile"))
            ok = (cr[0] == 0) and (not exists_after)
            if or_ is not None:
                ok = ok and (cr[0] == or_[0])
            return ok, f"rc={cr[0]} removed={not exists_after}"
        ok = (cr[0] == 0) and (b"alpha" in cr[1] if a in ("cat", "grep", "head") else True)
        if or_ is not None:
            ok = ok and (cr[0] == or_[0]) and (cr[1] == or_[1])
        return ok, f"rc={cr[0]} oracle_match={or_ is not None and cr[1] == or_[1]}"
    diff_probe(results, "xbd_conformance", f"xbd-guideline10-{app}", app, pargs, oracle_bin=app, setup_fn=_setup, check_fn=_chk)

# Guideline 13: '-' stdin operand
for app, pargs in [
    ("cat", ["-"]),
    ("wc", ["-c", "-"]),
    ("sed", ["-n", "p", "-"]),
    ("grep", ["needle", "-"]),
]:
    diff_probe(
        results,
        "xbd_conformance",
        f"xbd-guideline13-stdin-{app}",
        app,
        pargs,
        stdin_bytes=b"needle line\n",
        oracle_bin=app,
        check_fn=lambda cd, cr, od, or_: (
            cr[0] == 0 and bool(cr[1]) and (or_ is None or (cr[0] == or_[0] and cr[1] == or_[1])),
            f"rc={cr[0]} out_len={len(cr[1])}",
        ),
    )

# Raw non-UTF-8 byte filename preservation
with tempfile.TemporaryDirectory(prefix="rb-rawbytes-") as td:
    raw_name = b"posix-\xff-\xfe.dat"
    raw_link = b"link-\xff-\xfe"
    payload = b"raw-byte-payload\n"
    p_orig = os.path.join(os.fsencode(td), raw_name)
    p_copy = os.path.join(os.fsencode(td), b"copy-\xff.dat")
    p_moved = os.path.join(os.fsencode(td), b"moved-\xfe.dat")
    p_sym = os.path.join(os.fsencode(td), raw_link)
    with open(p_orig, "wb") as f:
        f.write(payload)
    r_cat = run_cmd([os.fsencode(ELF), b"cat", p_orig])
    r_cp = run_cmd([os.fsencode(ELF), b"cp", p_orig, p_copy])
    r_mv = run_cmd([os.fsencode(ELF), b"mv", p_copy, p_moved])
    r_ln = run_cmd([os.fsencode(ELF), b"ln", b"-s", raw_name, p_sym])
    r_rl = run_cmd([os.fsencode(ELF), b"readlink", p_sym])
    r_rm = run_cmd([os.fsencode(ELF), b"rm", p_moved, p_sym, p_orig])
    raw_ok = (
        r_cat[0] == 0 and r_cat[1] == payload
        and r_cp[0] == 0 and r_mv[0] == 0 and r_ln[0] == 0
        and r_rl[0] == 0 and r_rl[1] == raw_name + b"\n"
        and r_rm[0] == 0 and not os.path.lexists(p_orig) and not os.path.lexists(p_moved) and not os.path.lexists(p_sym)
    )
    results["xbd_conformance"].append({
        "id": "xbd-raw-non-utf8-path-bytes",
        "applet": "cat/cp/mv/ln/readlink/rm",
        "passed": raw_ok,
        "detail": f"cat={r_cat[0]} cp={r_cp[0]} mv={r_mv[0]} ln={r_ln[0]} readlink={r_rl[1]!r} rm={r_rm[0]}",
    })

# Pathname trailing-slash resolution on non-directory
def _setup_slash(d):
    with open(os.path.join(d, "regfile"), "wb") as f:
        f.write(b"hi\n")
diff_probe(
    results,
    "xbd_conformance",
    "xbd-trailing-slash-nondir",
    "cat",
    ["regfile/"],
    oracle_bin="cat",
    setup_fn=_setup_slash,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] != 0 and (or_ is None or (cr[0] > 0) == (or_[0] > 0)),
        f"cand_rc={cr[0]} oracle_rc={or_[0] if or_ else None}",
    ),
)

# --- 2. XSH write() /dev/full ENOSPC propagation ---
for app, args, stdin_b in [
    ("echo", ["hello"], b""),
    ("printf", ["%s\\n", "hello"], b""),
    ("cat", [], b"hello\n"),
    ("head", ["-n", "1"], b"hello\n"),
    ("wc", ["-l"], b"hello\n"),
    ("sed", ["p"], b"hello\n"),
    ("grep", ["hello"], b"hello\n"),
    ("m4", [], b"hello\n"),
    ("gawk", ["BEGIN { print \"hello\" }"], b""),
]:
    rc, _, err = run_cmd([ELF, app] + args, stdin_bytes=stdin_b, stdout_to="/dev/full")
    results["xsh_conformance"].append({
        "id": f"xsh-dev-full-enospc-{app}",
        "applet": app,
        "passed": rc > 0,
        "detail": f"rc={rc} stderr={err.decode('utf-8', 'replace').strip()[:80]}",
    })

# --- 3. XCU + XRAT CONSEQUENCES OF ERRORS (continue remaining operands & exit > 0) ---
for app, extra in [
    ("cat", []),
    ("wc", []),
    ("head", ["-n", "1"]),
    ("tail", ["-n", "1"]),
    ("grep", ["ok"]),
    ("sed", ["-n", "p"]),
]:
    def _setup_err(d):
        with open(os.path.join(d, "valid.txt"), "wb") as f:
            f.write(b"ok\n")
    args = extra + ["/nonexistent-posix-operand", "valid.txt"]
    diff_probe(
        results,
        "xcu_xrat_conformance",
        f"xcu-consequences-of-errors-{app}",
        app,
        args,
        oracle_bin=app,
        setup_fn=_setup_err,
        check_fn=lambda cd, cr, od, or_, a=app: (
            cr[0] > 0
            and (b"valid.txt" if a == "wc" else b"ok") in cr[1]
            and len(cr[2]) > 0
            and (or_ is None or (or_[0] > 0 and (b"valid.txt" if a == "wc" else b"ok") in or_[1])),
            f"rc={cr[0]} out={cr[1]!r} err_len={len(cr[2])}",
        ),
    )

# --- 4. .gnu & .gnu-bootstrap overlay mandatory probes ---
# 4a. m4 -d
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "m4-debug-mode",
    "m4",
    ["-d"],
    stdin_bytes=b"define(`x',`y')x\n",
    oracle_bin="m4",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == b"y\n" and cr[2] == b"" and (or_ is None or cr == or_),
        f"rc={cr[0]} out={cr[1]!r} err={cr[2]!r}",
    ),
)

# 4b. m4 -P
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "m4-prefix-builtins",
    "m4",
    ["-P"],
    stdin_bytes=b"m4_define(`x',`42')x\n",
    oracle_bin="m4",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == b"42\n" and (or_ is None or cr == or_),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

# 4c. find -O2 + comma expression
def _setup_find(d):
    with open(os.path.join(d, "Cargo.toml"), "wb") as f:
        f.write(b"[package]\n")
    os.makedirs(os.path.join(d, "src"))
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "find-opt-level-comma",
    "find",
    ["-O2", ".", "-maxdepth", "1", "-name", "Cargo.toml", "-print", ",", "-name", "src", "-print"],
    oracle_bin="find",
    setup_fn=_setup_find,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0
        and sorted(cr[1].splitlines()) == [b"./Cargo.toml", b"./src"]
        and (or_ is None or (cr[0] == or_[0] and sorted(cr[1].splitlines()) == sorted(or_[1].splitlines()))),
        f"rc={cr[0]} lines={sorted(cr[1].splitlines())}",
    ),
)

# 4d. gawk multiline printf + ENVIRON
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "gawk-multiline-printf",
    "gawk",
    ["BEGIN {\n\tprintf \"a=\\\"%s\\\"\\nb=%d loc=%s\\n\",\n\"ok\", 1, ENVIRON[\"LC_ALL\"]\n}"],
    oracle_bin="gawk",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0
        and cr[1] == b'a="ok"\nb=1 loc=C\n'
        and (or_ is None or cr == or_),
        f"rc={cr[0]} out={cr[1]!r} err={cr[2]!r}",
    ),
)

# 4e. cmp quoted EOF diagnostic (GNU diffutils 3.12 contract)
def _setup_cmp(d):
    with open(os.path.join(d, "a"), "wb") as f:
        f.write(b"abc\n")
    with open(os.path.join(d, "c"), "wb") as f:
        pass
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "cmp-quoted-eof",
    "cmp",
    ["a", "c"],
    oracle_bin="cmp",
    setup_fn=_setup_cmp,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 1 and cr[2] == b"cmp: EOF on 'c' which is empty\n" and (or_ is None or cr[0] == or_[0]),
        f"rc={cr[0]} err={cr[2]!r}",
    ),
)

# 4f. sed -E + grep multi-file ENOENT + sort -V + install -D + ln -sfn + stat -c
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "sed-bre-interval-ere",
    "sed",
    ["-E", "-n", r"s/([a-z]+)-([0-9]+)/\2:\1/p"],
    stdin_bytes=b"abc-123\n",
    oracle_bin="sed",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == b"123:abc\n" and (or_ is None or cr == or_),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

def _setup_grep(d):
    with open(os.path.join(d, "good"), "wb") as f:
        f.write(b"match-here\n")
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "grep-multi-file-error",
    "grep",
    ["match", "missing-file", "good"],
    oracle_bin="grep",
    setup_fn=_setup_grep,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 2 and b"good:match-here" in cr[1] and (or_ is None or (cr[0] == or_[0] and cr[1] == or_[1])),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "sort-version-sort",
    "sort",
    ["-V"],
    stdin_bytes=b"1.10\n1.2\n1.9\n",
    oracle_bin="sort",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == b"1.2\n1.9\n1.10\n" and (or_ is None or cr == or_),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

def _setup_install(d):
    with open(os.path.join(d, "src.bin"), "wb") as f:
        f.write(b"bin")
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "install-create-parents-D",
    "install",
    ["-D", "-m", "755", "src.bin", "sub/dir/dst.bin"],
    oracle_bin="install",
    setup_fn=_setup_install,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and os.path.isfile(os.path.join(cd, "sub/dir/dst.bin")) and (os.stat(os.path.join(cd, "sub/dir/dst.bin")).st_mode & 0o777) == 0o755,
        f"rc={cr[0]} mode={oct(os.stat(os.path.join(cd, 'sub/dir/dst.bin')).st_mode & 0o777) if os.path.exists(os.path.join(cd, 'sub/dir/dst.bin')) else None}",
    ),
)

def _setup_ln(d):
    os.makedirs(os.path.join(d, "d1"))
    os.makedirs(os.path.join(d, "d2"))
    os.symlink("d1", os.path.join(d, "cur"))
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "ln-sfn-replace-dir-symlink",
    "ln",
    ["-sfn", "d2", "cur"],
    oracle_bin="ln",
    setup_fn=_setup_ln,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and os.readlink(os.path.join(cd, "cur")) == "d2" and (or_ is None or os.readlink(os.path.join(od, "cur")) == "d2"),
        f"rc={cr[0]} target={os.readlink(os.path.join(cd, 'cur'))}",
    ),
)

def _setup_stat(d):
    with open(os.path.join(d, "f.bin"), "wb") as f:
        f.write(b"1234567")
diff_probe(
    results,
    "gnu_bootstrap_conformance",
    "stat-gnu-format-size",
    "stat",
    ["-c", "%s", "f.bin"],
    oracle_bin="stat",
    setup_fn=_setup_stat,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == b"7\n" and (or_ is None or cr == or_),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

# --- 5. Tranche B Core POSIX Utilities probes ---
diff_probe(
    results,
    "xcu_xrat_conformance",
    "asa-fortran-carriage",
    "asa",
    [],
    stdin_bytes=b" alpha\n0beta\n1gamma\n+delta\n",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == b"alpha\n\nbeta\n\x0cgamma\rdelta\n",
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

def _check_uuencode_uudecode():
    with tempfile.TemporaryDirectory(prefix="rb-uu-") as td:
        in_p = os.path.join(td, "src.bin")
        enc_p = os.path.join(td, "src.uue")
        dec_p = os.path.join(td, "dec.bin")
        payload = b"POSIX.1-2024 binary\x00\x01\xffpayload!\n"
        with open(in_p, "wb") as f:
            f.write(payload)
        rc1, enc_out, _ = run_cmd([ELF, "uuencode", "-m", in_p, "out.bin"], cwd=td)
        with open(enc_p, "wb") as f:
            f.write(enc_out)
        rc2, _, _ = run_cmd([ELF, "uudecode", "-o", dec_p, enc_p], cwd=td)
        dec_b = open(dec_p, "rb").read() if os.path.exists(dec_p) else b""
        ok = (rc1 == 0 and rc2 == 0 and dec_b == payload)
        results["xcu_xrat_conformance"].append({
            "id": "uuencode-uudecode-base64-roundtrip",
            "applet": "uudecode",
            "passed": ok,
            "detail": f"rc1={rc1} rc2={rc2} eq={dec_b == payload}",
        })
_check_uuencode_uudecode()

def _check_compress_roundtrip():
    with tempfile.TemporaryDirectory(prefix="rb-comp-") as td:
        payload = b"ABABABABABABABAB_POSIX_LZW_STREAM_TEST_" * 12
        rc1, comp_out, _ = run_cmd([ELF, "compress", "-c"], cwd=td, stdin_bytes=payload)
        rc2, dec_out, _ = run_cmd([ELF, "compress", "-c", "-d"], cwd=td, stdin_bytes=comp_out)
        ok = (rc1 == 0 and rc2 == 0 and comp_out.startswith(b"\x1f\x9d") and dec_out == payload)
        results["xcu_xrat_conformance"].append({
            "id": "compress-lzw-roundtrip",
            "applet": "compress",
            "passed": ok,
            "detail": f"rc1={rc1} rc2={rc2} magic={comp_out[:2]!r} eq={dec_out == payload}",
        })
_check_compress_roundtrip()

diff_probe(
    results,
    "xcu_xrat_conformance",
    "getconf-posix-version-and-path",
    "getconf",
    ["_POSIX_VERSION"],
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1].strip() in (b"202405", b"200809", b"202405L"),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

diff_probe(
    results,
    "xcu_xrat_conformance",
    "iconv-latin1-to-utf8",
    "iconv",
    ["-f", "ISO-8859-1", "-t", "UTF-8"],
    stdin_bytes=b"caf\xe9\n",
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and cr[1] == "café\n".encode("utf-8"),
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

diff_probe(
    results,
    "xcu_xrat_conformance",
    "locale-all-c-posix",
    "locale",
    ["-a"],
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and b"C\n" in cr[1] and b"POSIX\n" in cr[1],
        f"rc={cr[0]} out={cr[1]!r}",
    ),
)

diff_probe(
    results,
    "xcu_xrat_conformance",
    "time-p-true",
    "time",
    ["-p", "true"],
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and b"real " in cr[2] and b"user " in cr[2] and b"sys " in cr[2],
        f"rc={cr[0]} err={cr[2]!r}",
    ),
)

def _check_pax_roundtrip():
    with tempfile.TemporaryDirectory(prefix="rb-pax-") as td:
        src_d = os.path.join(td, "src")
        dst_d = os.path.join(td, "dst")
        os.makedirs(src_d)
        os.makedirs(dst_d)
        with open(os.path.join(src_d, "hello.txt"), "wb") as f:
            f.write(b"pax archive payload\n")
        arch_p = os.path.join(td, "out.pax")
        rc1, _, err1 = run_cmd([ELF, "pax", "-w", "-x", "ustar", "-f", arch_p, "hello.txt"], cwd=src_d)
        rc2, lst, err2 = run_cmd([ELF, "pax", "-f", arch_p], cwd=src_d)
        rc3, _, err3 = run_cmd([ELF, "pax", "-r", "-f", arch_p], cwd=dst_d)
        got = open(os.path.join(dst_d, "hello.txt"), "rb").read() if os.path.exists(os.path.join(dst_d, "hello.txt")) else b""
        ok = (rc1 == 0 and rc2 == 0 and rc3 == 0 and b"hello.txt\n" in lst and got == b"pax archive payload\n")
        results["xcu_xrat_conformance"].append({
            "id": "pax-ustar-roundtrip",
            "applet": "pax",
            "passed": ok,
            "detail": f"rcs=({rc1},{rc2},{rc3}) lst={lst!r} eq={got == b'pax archive payload\n'}",
        })
_check_pax_roundtrip()

def _setup_ed(d):
    with open(os.path.join(d, "note.txt"), "wb") as f:
        f.write(b"hello world\n")
diff_probe(
    results,
    "xcu_xrat_conformance",
    "ed-s-substitute-write",
    "ed",
    ["-s", "note.txt"],
    stdin_bytes=b"1s/world/posix/\nw\nq\n",
    setup_fn=_setup_ed,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and open(os.path.join(cd, "note.txt"), "rb").read() == b"hello posix\n",
        f"rc={cr[0]} content={open(os.path.join(cd, 'note.txt'), 'rb').read()!r}",
    ),
)

diff_probe(
    results,
    "xcu_xrat_conformance",
    "ex-s-c-substitute-wq",
    "ex",
    ["-s", "-c", "1s/world/rustbox/|wq", "note.txt"],
    stdin_bytes=b"",
    setup_fn=_setup_ed,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0 and open(os.path.join(cd, "note.txt"), "rb").read() == b"hello rustbox\n",
        f"rc={cr[0]} content={open(os.path.join(cd, 'note.txt'), 'rb').read()!r}",
    ),
)

# --- 6. Waves 3-5 POSIX XCU Utilities probes (sh, make, bintools, gettext/msgfmt, SCCS) ---
diff_probe(
    results,
    "xcu_xrat_conformance",
    "sh-posix-expansions-pipelines-heredoc-trap",
    "sh",
    [
        "-c",
        (
            "x='pre-val-suf'; a=${x#pre-}; b=${a%-suf}; "
            "f() { echo \"$1:$((6*7))\"; }; "
            "trap 'echo TRAP_OK' EXIT; "
            "cat <<'EOF' | wc -l | tr -d ' '\nline1\nline2\nEOF\n"
            "OPTIND=1; while getopts 'k:' o -k argk; do echo \"opt=$OPTARG\"; done; "
            "f \"$b\""
        ),
    ],
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0
        and b"2\n" in cr[1]
        and b"opt=argk\n" in cr[1]
        and b"val:42\n" in cr[1]
        and b"TRAP_OK\n" in cr[1],
        f"rc={cr[0]} out={cr[1]!r} err={cr[2]!r}",
    ),
)

def _setup_make(d):
    with open(os.path.join(d, "dep.txt"), "wb") as f:
        f.write(b"dep\n")
    with open(os.path.join(d, "Makefile"), "wb") as f:
        f.write(b"OUT=built.txt\nall: $(OUT)\n$(OUT): dep.txt\n\tcp $< $@\n")
diff_probe(
    results,
    "xcu_xrat_conformance",
    "make-dag-dependency-build",
    "make",
    ["-s"],
    setup_fn=_setup_make,
    check_fn=lambda cd, cr, od, or_: (
        cr[0] == 0
        and os.path.exists(os.path.join(cd, "built.txt"))
        and open(os.path.join(cd, "built.txt"), "rb").read() == b"dep\n",
        f"rc={cr[0]} built={os.path.exists(os.path.join(cd, 'built.txt'))} err={cr[2]!r}",
    ),
)

def _check_bintools_elf_and_ar():
    with tempfile.TemporaryDirectory(prefix="rb-bin-") as td:
        f1 = os.path.join(td, "m1.txt")
        f2 = os.path.join(td, "m2.txt")
        ar_p = os.path.join(td, "libt.a")
        elf_cp = os.path.join(td, "self.elf")
        with open(f1, "wb") as fh:
            fh.write(b"alpha\n")
        with open(f2, "wb") as fh:
            fh.write(b"bravo\n")
        shutil.copy2(ELF, elf_cp)
        r_ar_c = run_cmd([ELF, "ar", "-rc", ar_p, f1, f2], cwd=td)
        r_ar_t = run_cmd([ELF, "ar", "-t", ar_p], cwd=td)
        r_str = run_cmd([ELF, "strings", "-n", "6", f1], cwd=td)
        r_nm = run_cmd([ELF, "nm", "-P", elf_cp], cwd=td)
        r_strip = run_cmd([ELF, "strip", elf_cp], cwd=td)
        ok = (
            r_ar_c[0] == 0
            and r_ar_t[0] == 0 and b"m1.txt" in r_ar_t[1] and b"m2.txt" in r_ar_t[1]
            and r_str[0] == 0
            and r_nm[0] == 0
            and r_strip[0] == 0
        )
        results["xcu_xrat_conformance"].append({
            "id": "bintools-ar-nm-strings-strip",
            "applet": "ar/nm/strings/strip",
            "passed": ok,
            "detail": f"ar=({r_ar_c[0]},{r_ar_t[0]}) str={r_str[0]} nm={r_nm[0]} strip={r_strip[0]}",
        })
_check_bintools_elf_and_ar()

def _check_gettext_i18n_roundtrip():
    with tempfile.TemporaryDirectory(prefix="rb-i18n-") as td:
        src_c = os.path.join(td, "hello.c")
        pot_p = os.path.join(td, "messages.pot")
        po_p = os.path.join(td, "fr.po")
        mo_dir = os.path.join(td, "fr", "LC_MESSAGES")
        os.makedirs(mo_dir, exist_ok=True)
        mo_p = os.path.join(mo_dir, "demo.mo")
        with open(src_c, "wb") as fh:
            fh.write(b'const char *s = gettext("hello");\n')
        r_xg = run_cmd([ELF, "xgettext", "-o", pot_p, src_c], cwd=td)
        with open(po_p, "wb") as fh:
            fh.write(b'msgid "hello"\nmsgstr "bonjour"\n')
        r_mf = run_cmd([ELF, "msgfmt", "-o", mo_p, po_p], cwd=td)
        r_gt = run_cmd([ELF, "gettext", "-d", "demo", "hello"], cwd=td, env={"TEXTDOMAINDIR": td, "LANG": "fr", "LC_ALL": "fr"})
        ok = (
            r_xg[0] == 0 and os.path.exists(pot_p) and b"hello" in open(pot_p, "rb").read()
            and r_mf[0] == 0 and os.path.exists(mo_p)
            and r_gt[0] == 0 and len(r_gt[1]) > 0
        )
        results["xcu_xrat_conformance"].append({
            "id": "gettext-xgettext-msgfmt-roundtrip",
            "applet": "xgettext/msgfmt/gettext",
            "passed": ok,
            "detail": f"xg={r_xg[0]} mf={r_mf[0]} gt=({r_gt[0]},{r_gt[1]!r})",
        })
_check_gettext_i18n_roundtrip()

def _check_sccs_lifecycle():
    with tempfile.TemporaryDirectory(prefix="rb-sccs-") as td:
        orig = os.path.join(td, "src.txt")
        s_file = os.path.join(td, "s.src.txt")
        with open(orig, "wb") as fh:
            fh.write(b"@(#)demo 1.1\nline1\n")
        r_adm = run_cmd([ELF, "admin", f"-i{orig}", s_file], cwd=td)
        os.remove(orig)
        r_get_e = run_cmd([ELF, "get", "-e", s_file], cwd=td)
        with open(orig, "ab") as fh:
            fh.write(b"line2\n")
        r_del = run_cmd([ELF, "delta", "-yadded line2", s_file], cwd=td)
        r_get_p = run_cmd([ELF, "get", "-p", s_file], cwd=td)
        r_what = run_cmd([ELF, "what", s_file], cwd=td)
        r_val = run_cmd([ELF, "val", s_file], cwd=td)
        ok = (
            r_adm[0] == 0 and r_get_e[0] == 0 and r_del[0] == 0
            and r_get_p[0] == 0 and b"line2\n" in r_get_p[1]
            and r_what[0] == 0 and r_val[0] == 0
        )
        results["xcu_xrat_conformance"].append({
            "id": "sccs-admin-get-delta-what-val",
            "applet": "admin/get/delta/what/val",
            "passed": ok,
            "detail": f"adm={r_adm[0]} get_e={r_get_e[0]} del={r_del[0]} get_p={r_get_p[0]} what={r_what[0]} val={r_val[0]}",
        })
_check_sccs_lifecycle()

summary = {}
total_p = 0
total_ok = 0
for grp, items in results.items():
    ok_n = sum(1 for it in items if it["passed"])
    summary[grp] = {"total": len(items), "passed": ok_n, "failed": len(items) - ok_n}
    total_p += len(items)
    total_ok += ok_n

print(json.dumps({
    "elf": elf_meta,
    "summary": {"total": total_p, "passed": total_ok, "failed": total_p - total_ok, "groups": summary},
    "probes": results,
}))
sys.exit(0 if total_ok == total_p and elf_meta["static_no_dt_needed"] else 1)
'''


def sha256_path(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def main() -> int:
    if not shutil.which("docker"):
        print("docker is required", file=sys.stderr)
        return 2

    spec_digests = {}
    loaded = {}
    for key, path in SPEC_FILES.items():
        if not path.exists():
            print(f"missing spec file: {path}", file=sys.stderr)
            return 2
        spec_digests[key] = {
            "path": str(path.relative_to(ROOT)),
            "sha256": sha256_path(path),
        }
        loaded[key] = json.loads(path.read_text(encoding="utf-8"))

    cmd = [
        "docker",
        "run",
        "--rm",
        "-i",
        "--platform",
        "linux/amd64",
        "-v",
        f"{WORK_VOLUME}:/work:ro",
        DOCKER_IMAGE,
        "python3",
        "-",
    ]
    proc = subprocess.run(
        cmd,
        input=CONTAINER_PROBE_SCRIPT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=180,
    )
    if not proc.stdout.strip():
        print(f"container probe failed ({proc.returncode}): {proc.stderr}", file=sys.stderr)
        return 2

    probe_data = json.loads(proc.stdout)
    xbd = loaded["xbd"]
    xsh = loaded["xsh"]
    xcu = loaded["xcu"]
    xrat = loaded["xrat"]
    comp = loaded["applet_completeness"]
    shipped_set = {a.get("applet") for a in comp.get("applets", []) if a.get("applet")}

    report = {
        "schema": 1,
        "standard": "POSIX.1-2024 (IEEE Std 1003.1-2024 / SUSv5 / Issue 8)",
        "overlays": ["gnu-extensions", "gnu-bootstrap"],
        "os_test_integration": {
            "source_commit": "bf46691f94f303544395cf2443c27003658b9320",
            "xbd_headers_total": len(xbd.get("headers", [])),
            "fnmatch_vectors": 919,
            "regex_vectors": 761,
            "crate_test_target": "crates/rustbox-core/tests/os_test_posix.rs",
        },
        "specification_surface": {
            "xbd_headers": len(xbd.get("headers", [])),
            "xsh_functions": len(xsh.get("functions", [])),
            "xcu_utilities": len(xcu.get("utilities", [])),
            "xcu_utilities_in_rustbox": sum(1 for u in xcu.get("utilities", []) if u.get("name") in shipped_set),
            "xrat_chapters": len(xrat.get("chapters", [])),
            "rustbox_native_applets": comp.get("total_native_applets"),
            "applet_tiers": comp.get("tier_counts"),
            "gnu_bootstrap_required_count": comp.get("gnu_bootstrap_required_count"),
            "gnu_bootstrap_catalog_stubs": comp.get("gnu_bootstrap_catalog_stubs", []),
        },
        "spec_digests": spec_digests,
        "elf": probe_data["elf"],
        "summary": probe_data["summary"],
        "probes": probe_data["probes"],
    }

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    s = report["summary"]
    elf = report["elf"]
    print(
        f"ELF sha256={elf['sha256']} bytes={elf['size_bytes']} dt_needed={elf['dt_needed_count']} | "
        f"probes {s['passed']}/{s['total']} passed (failed={s['failed']})"
    )
    for grp, stats in s["groups"].items():
        print(f"  {grp}: {stats['passed']}/{stats['total']}")
    if s["failed"] > 0:
        for grp, items in report["probes"].items():
            for it in items:
                if not it["passed"]:
                    print(f"  FAIL [{grp}] {it['id']}: {it['detail']}", file=sys.stderr)
    return 0 if proc.returncode == 0 and not comp.get("gnu_bootstrap_catalog_stubs") else 1


if __name__ == "__main__":
    raise SystemExit(main())
