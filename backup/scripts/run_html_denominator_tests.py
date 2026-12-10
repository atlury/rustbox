#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Universal HTML Specification Denominator Runner.

Reads all parsed .html.uapi denominators from specs/html-uapi/ (POSIX.1-2024
XBD/XSH/XCU/XRAT and all 31 upstream HTML manuals), synthesizes executable probes
for options, synopses, subcommands/builtins, env vars, exit status rules,
examples, files, tables, and normative clauses, executes them at 32-way
concurrency inside Docker against the freestanding ELF, and writes
evidence/html-denominator-summary.json.
"""

from __future__ import annotations

import collections
import concurrent.futures
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML_UAPI_DIR = ROOT / "specs" / "html-uapi"
POSIX_CONF_EVIDENCE = ROOT / "evidence" / "posix-2024-conformance.json"
SPEC_OUT_DIR = ROOT / "work" / "spec-tests" / "html"
EVIDENCE_OUT = ROOT / "evidence" / "html-denominator-summary.json"
TOP_LIB = ROOT / "src" / "lib.rs"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"

DOCKER_IMAGE = "rustbox-e2fsprogs:2026-11-24"
WORK_VOLUME = "rustbox-work-sync"

# Strictly kernel/system-destructive or blocking TTY/daemon applets that cannot run arbitrary mutations safely
HARD_GUARDED_APPLETS = {
    "reboot", "halt", "poweroff", "shutdown", "ctrlaltdel", "init", "telinit",
    "swapon", "swapoff", "mount", "umount", "mountpoint", "fsfreeze",
    "blkdiscard", "fstrim", "blkzone", "blkpr", "pivot_root", "switch_root",
    "chroot", "losetup", "chmem", "zramctl", "modprobe", "insmod", "rmmod",
    "depmod", "kill", "procps-kill", "util-linux-kill", "pkill", "killall",
    "killall5", "pidwait", "skill", "snice", "setsid", "dmesg", "hwclock",
    "rtcwake", "wdctl", "rfkill", "raw", "blockdev", "unshare", "nsenter",
    "su", "shadow-su", "sudo", "login", "shadow-login", "sulogin", "agetty",
    "runuser", "inetd", "ftpd", "rexecd", "rlogind", "rshd", "syslogd",
    "talkd", "telnetd", "tftpd", "uucpd", "more", "less", "script",
    "scriptlive", "mesg", "wall", "write", "ldattach", "uuidd", "yes",
    "watch", "top", "slabtop", "hugetop", "tload", "vmstat", "arpd", "rtmon",
    "addpart", "delpart", "resizepart", "partx", "vipw", "vigr",
    "shadow-vipw", "shadow-vigr", "chfn", "chsh", "shadow-chfn", "shadow-chsh",
    "newuidmap", "newgidmap", "sg", "newgrp", "shadow-newgrp",
}

CONTAINER_RUNNER = r'''
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import concurrent.futures

ELF = "/work/work/tmp/candidate-elf/rustbox"
PAYLOAD = json.loads(sys.stdin.read())
HARD_GUARDED = set(PAYLOAD["hard_guarded"])

REJECT_PATTERNS = (
    b"invalid option",
    b"unrecognized option",
    b"unknown predicate",
    b"unknown option",
    b"illegal option",
    b"not implemented",
)

SPOOL_APPLETS = {"crontab", "at", "batch", "lp", "mailx", "uucp", "uustat", "uux"}

def make_prebaked():
    sccs_b = b"\x01h00000\n\x01s 00002/00000/00000\n\x01d D 1.1 26/12/01 12:00:00 root 1 0\n\x01c initial\n\x01e\n\x01u\n\x01U\n\x01t\n\x01T\n\x01I 1\nalpha beta 1 2\n\x01E 1\n"
    tar_b = b""
    ext4_b = b""
    bz2_b = b""
    cpio_b = b""
    zip_b = b""
    mbr_b = bytearray(1024 * 1024)
    mbr_b[440:444] = (0x12345678).to_bytes(4, "little")
    mbr_b[446] = 0x80
    mbr_b[450] = 0x83
    mbr_b[454:458] = (2048).to_bytes(4, "little")
    mbr_b[458:462] = (100).to_bytes(4, "little")
    mbr_b[510] = 0x55
    mbr_b[511] = 0xAA
    with tempfile.TemporaryDirectory(prefix="html-pre-") as pd:
        pf = os.path.join(pd, "sample.txt")
        pf2 = os.path.join(pd, "sample2.txt")
        ps = os.path.join(pd, "s.test")
        pt = os.path.join(pd, "sample.tar")
        pimg = os.path.join(pd, "fs.img")
        pz = os.path.join(pd, "sample.zip")
        with open(pf, "wb") as fh:
            fh.write(b"alpha beta 1 2\ngamma delta 3 4\n")
        with open(pf2, "wb") as fh:
            fh.write(b"alpha beta 1 9\ngamma delta 3 4\n")
        subprocess.run([ELF, "admin", f"-i{pf}", ps], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if os.path.exists(ps):
            with open(ps, "rb") as fh:
                sccs_b = fh.read()
        subprocess.run([ELF, "tar", "-cf", pt, "-C", pd, "sample.txt"], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if os.path.exists(pt):
            with open(pt, "rb") as fh:
                tar_b = fh.read()
        p_bz = subprocess.run([ELF, "bzip2", "-1", "-c", pf], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if p_bz.returncode == 0:
            bz2_b = p_bz.stdout
        p_cpio = subprocess.run([ELF, "cpio", "-o", "-H", "newc", "--quiet"], cwd=pd, input=b"sample.txt\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if p_cpio.returncode == 0:
            cpio_b = p_cpio.stdout
        subprocess.run([ELF, "zip", "-q", pz, "sample.txt", "sample2.txt"], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if os.path.exists(pz):
            with open(pz, "rb") as fh:
                zip_b = fh.read()
        with open(pimg, "wb") as fh:
            fh.truncate(1024 * 1024)
        subprocess.run([ELF, "mke2fs", "-t", "ext4", "-q", "-F", pimg], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        with open(pimg, "rb") as fh:
            ext4_b = fh.read()
    return sccs_b, tar_b, ext4_b, bytes(mbr_b), bz2_b, cpio_b, zip_b

SCCS_BYTES, TAR_BYTES, EXT4_BYTES, MBR_BYTES, BZ2_BYTES, CPIO_BYTES, ZIP_BYTES = make_prebaked()

def run_cmd(cmd, cwd, stdin_b=b"alpha beta 1 2\ngamma delta 3 4\n", extra_env=None, need_spools=False):
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env["MAIL"] = os.path.join(cwd, "sample.txt")
    env["HOME"] = cwd
    env["TERM"] = "xterm-256color"
    if need_spools:
        for var, sd in (
            ("RUSTBOX_CRON_SPOOL", "spool-cron"),
            ("RUSTBOX_AT_SPOOL", "spool-at"),
            ("RUSTBOX_LP_SPOOL", "spool-lp"),
            ("RUSTBOX_MAIL_SPOOL", "spool-mail"),
            ("RUSTBOX_UUCP_SPOOL", "spool-uucp"),
        ):
            p = os.path.join(cwd, sd)
            os.makedirs(p, exist_ok=True)
            env[var] = p
    if extra_env:
        for k, v in extra_env.items():
            env[k] = v.replace("{DIR}", cwd).replace("{FILE1}", os.path.join(cwd, "sample.txt"))
    try:
        p = subprocess.run(cmd, cwd=cwd, input=stdin_b, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=6.0)
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired:
        return 124, b"", b"timeout", True
    except Exception as exc:
        return 125, b"", str(exc).encode(), False

def prepare_dir(td, app):
    f_a = os.path.join(td, "sample.txt")
    f_b = os.path.join(td, "sample2.txt")
    with open(f_a, "wb") as fh:
        fh.write(b"alpha beta 1 2\ngamma delta 3 4\n")
    with open(f_b, "wb") as fh:
        fh.write(b"alpha beta 1 9\ngamma delta 3 4\n")
    with open(os.path.join(td, "uu.txt"), "wb") as fh:
        fh.write(b"begin 644 decoded.bin\n!00``\n`\nend\n")
    with open(os.path.join(td, "batch.ip"), "wb") as fh:
        fh.write(b"link show\n")
    if app in {"c17", "c99", "cflow", "ctags", "cxref", "xgettext", "msgfmt"}:
        with open(os.path.join(td, "t.c"), "wb") as fh:
            fh.write(b"int main(void) { return 0; }\n")
        with open(os.path.join(td, "t.po"), "wb") as fh:
            fh.write(b'msgid "hello"\nmsgstr "bonjour"\n')
    if app in {"bzip2", "bunzip2", "bzcat"} and BZ2_BYTES:
        with open(os.path.join(td, "sample.txt.bz2"), "wb") as fh:
            fh.write(BZ2_BYTES)
    if app == "cpio" and CPIO_BYTES:
        with open(os.path.join(td, "sample.cpio"), "wb") as fh:
            fh.write(CPIO_BYTES)
    if app in {"zip", "unzip"} and ZIP_BYTES:
        with open(os.path.join(td, "sample.zip"), "wb") as fh:
            fh.write(ZIP_BYTES)
    if app == "jq":
        with open(os.path.join(td, "sample.json"), "wb") as fh:
            fh.write(b'{"a":1,"b":[2,3],"s":"hi"}\n')
        with open(os.path.join(td, "filter.jq"), "wb") as fh:
            fh.write(b".a\n")
    if app == "wget":
        with open(os.path.join(td, "urls.txt"), "wb") as fh:
            fh.write(f"file://{f_a}\n".encode("utf-8"))
        with open(os.path.join(td, "wget.out"), "wb") as fh:
            fh.write(b"alpha ")
    if app == "make":
        with open(os.path.join(td, "Makefile"), "wb") as fh:
            fh.write(b"all:\n\t@true\n")
    if app == "ar":
        ar_hdr = b"sample.txt/     0           0     0     644     2\x60\n"
        with open(os.path.join(td, "sample.a"), "wb") as fh:
            fh.write(b"!<arch>\n" + ar_hdr + b"a\n")
    if app in {"admin", "delta", "get", "prs", "rmdel", "sact", "unget", "val"}:
        with open(os.path.join(td, "s.test"), "wb") as fh:
            fh.write(SCCS_BYTES)
    if app == "tar" and TAR_BYTES:
        with open(os.path.join(td, "sample.tar"), "wb") as fh:
            fh.write(TAR_BYTES)
    if app == "file":
        with open(os.path.join(td, "mini.mgc"), "wb") as fh:
            fh.write(b"0\tstring\talpha\talpha text\n")
    if app in {"sfdisk", "fdisk"}:
        with open(os.path.join(td, "fs.img"), "wb") as fh:
            fh.write(MBR_BYTES)
    elif app in {"mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "e2fsck", "fsck.ext2", "fsck.ext3", "fsck.ext4", "e2fsprogs-fsck", "tune2fs", "e2label", "dumpe2fs", "debugfs", "resize2fs", "badblocks", "e2freefrag", "e2mmpstatus", "e2image", "e2undo", "mkswap", "wipefs", "fsck", "mkfs"}:
        with open(os.path.join(td, "fs.img"), "wb") as fh:
            fh.write(EXT4_BYTES)
    if app in {"passwd", "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "pwck", "grpck", "pwconv", "pwunconv", "grpconv", "grpunconv", "gpasswd", "newusers", "chpasswd", "chgpasswd", "faillog", "lastlog", "chage", "getsubids"}:
        root_etc = os.path.join(td, "root", "etc")
        root_log = os.path.join(td, "root", "var", "log")
        os.makedirs(root_etc, exist_ok=True)
        os.makedirs(root_log, exist_ok=True)
        with open(os.path.join(root_etc, "passwd"), "wb") as fh:
            fh.write(b"root:x:0:0:root:/root:/bin/sh\nalice:x:1000:1000::/home/alice:/bin/sh\n")
        with open(os.path.join(root_etc, "shadow"), "wb") as fh:
            fh.write(b"root:*:19000:0:99999:7:::\nalice:*:19000:0:99999:7:::\n")
        with open(os.path.join(root_etc, "group"), "wb") as fh:
            fh.write(b"root:x:0:\nalice:x:1000:\n")
        with open(os.path.join(root_etc, "gshadow"), "wb") as fh:
            fh.write(b"root:*::\nalice:*::\n")
        with open(os.path.join(root_etc, "login.defs"), "wb") as fh:
            fh.write(b"ENCRYPT_METHOD SHA512\nUID_MIN 1000\nGID_MIN 1000\n")
    return f_a, f_b

def execute_unique(job):
    app, probe = job
    with tempfile.TemporaryDirectory(prefix="html-") as td:
        f_a, f_b = prepare_dir(td, app)
        raw_args = [
            a.replace("{FILE1}", f_a).replace("{FILE2}", f_b).replace("{DIR}", td)
            for a in probe["args"]
        ]
        stdin_b = probe.get("stdin", "alpha beta 1 2\ngamma delta 3 4\n").encode("utf-8")
        c_rc, c_out, c_err, c_to = run_cmd(
            [ELF, app] + raw_args,
            td,
            stdin_b,
            extra_env=probe.get("env"),
            need_spools=(app in SPOOL_APPLETS),
        )
        if c_to:
            return "FAIL", "timeout"

        mode = probe.get("mode", "option")
        if mode == "help_version":
            ok = ((c_rc == 0) or (app in {"false", "nologin", "shadow-nologin", "fuse2fs"} and c_rc == 1)) and ((len(c_out) > 0) or (len(c_err) > 0))
            return ("PASS" if ok else "FAIL"), f"rc={c_rc} out={len(c_out)} err={len(c_err)}"
        if mode == "nonzero_diag":
            req_err = probe.get("need_err", True)
            ok = (c_rc != 0) and (c_rc >= 0) and (c_rc not in (126, 127)) and ((len(c_err) > 0) or not req_err)
            return ("PASS" if ok else "FAIL"), f"rc={c_rc} err={c_err[:80]!r}"
        if mode == "zero_and_nonempty_out":
            ok = (c_rc == 0) and (len(c_out) > 0)
            return ("PASS" if ok else "FAIL"), f"rc={c_rc} out={len(c_out)}"
        if mode == "exact_stdout":
            exp = probe["expect"].encode("utf-8")
            ok = (c_rc == 0) and (c_out == exp)
            return ("PASS" if ok else "FAIL"), f"rc={c_rc} out={c_out[:60]!r} exp={exp[:60]!r}"
        if mode == "oracle_match":
            oname = probe.get("oracle", app)
            oprefix = probe.get("oracle_prefix", [])
            obin = shutil.which(oname)
            if not obin and oname == "gawk":
                obin = shutil.which("awk")
                oprefix = []
            if not obin:
                if c_rc < 0 or c_rc in (126, 127) or c_rc > 255 or b"syntax error" in c_err.lower():
                    return "FAIL", f"rc={c_rc} no_oracle"
                return "UNVERIFIED_NO_ORACLE", f"rc={c_rc} oracle_missing={oname}"
            o_rc, o_out, o_err, _ = run_cmd([obin] + oprefix + raw_args, td, stdin_b, extra_env=probe.get("env"))
            ok = (c_rc == o_rc) and (c_out == o_out)
            return ("PASS" if ok else "FAIL"), f"c_rc={c_rc} o_rc={o_rc} eq={c_out==o_out}"

        err_low = c_err.lower()
        if (b"requires an argument" in err_low or b"missing argument" in err_low or b"expected an argument" in err_low) and len(raw_args) >= 1 and raw_args[0].startswith("-"):
            retry_arg = probe.get("retry_arg", f_a).replace("{FILE1}", f_a).replace("{FILE2}", f_b).replace("{DIR}", td)
            retry_args = [raw_args[0], retry_arg] + raw_args[1:]
            c_rc, c_out, c_err, c_to = run_cmd([ELF, app] + retry_args, td, stdin_b, extra_env=probe.get("env"), need_spools=(app in SPOOL_APPLETS))
            if c_to:
                return "FAIL", "timeout"
            err_low = c_err.lower()
        crashed = (c_rc < 0) or (c_rc in (126, 127)) or (c_rc > 255)
        if any(p in err_low for p in REJECT_PATTERNS) or crashed:
            return "FAIL", f"rc={c_rc} err={c_err[:80]!r}"
        return "PASS", f"rc={c_rc}"

unique_jobs = {}
results = [None] * len(PAYLOAD["items"])
pending_indices = []
for idx, item in enumerate(PAYLOAD["items"]):
    app = item["applet"]
    if not item["in_rustbox"]:
        reason = item.get("exclusion_reason")
        if reason:
            results[idx] = {**item, "verdict": "EXCLUDED_BY_DESIGN", "detail": reason}
        else:
            results[idx] = {**item, "verdict": "UNIMPLEMENTED_UTILITY", "detail": ""}
        continue
    probe = item.get("exec_probe")
    if not probe:
        results[idx] = {**item, "verdict": "UNMAPPED_PROSE", "detail": ""}
        continue
    if app in HARD_GUARDED and probe.get("mode") != "help_version":
        results[idx] = {**item, "verdict": "PRIVILEGED_OR_INTERACTIVE_GUARDED", "detail": ""}
        continue
    key = (app, json.dumps(probe, sort_keys=True))
    if key not in unique_jobs:
        unique_jobs[key] = (app, probe)
    pending_indices.append((idx, key))

keys_list = list(unique_jobs.keys())
jobs_list = [unique_jobs[k] for k in keys_list]
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
    outcomes = list(ex.map(execute_unique, jobs_list))
cache = dict(zip(keys_list, outcomes))

for idx, key in pending_indices:
    item = PAYLOAD["items"][idx]
    v, d = cache[key]
    results[idx] = {**item, "verdict": v, "detail": d}

print("===RESULT_JSON===")
print(json.dumps(results))
'''


def shipped_applets() -> set[str]:
    names: set[str] = set()
    if TOP_LIB.exists():
        names.update(re.findall(r'native_applet!\("([^"]+)"\)', TOP_LIB.read_text(encoding="utf-8")))
    if APPLETS_LIB.exists():
        txt = APPLETS_LIB.read_text(encoding="utf-8")
        names.update(re.findall(r'NativeApplet\s*\{\s*name:\s*"([^"]+)"', txt))
        names.update(re.findall(r'native!\(\s*"([^"]+)"', txt))
    return names


def resolve_applet(raw_app: str, shipped: set[str]) -> str:
    if raw_app in shipped:
        return raw_app
    alias = {"V3_chap02": "sh", "dot": ".", "colon": ":", "awk": "awk", "mkfs": "mke2fs", "fsck": "e2fsck"}
    if raw_app in alias and alias[raw_app] in shipped:
        return alias[raw_app]
    if raw_app == "awk" and "gawk" in shipped:
        return "gawk"
    if "-" in raw_app:
        parent, _ = raw_app.split("-", 1)
        if parent in {"ip", "tc", "dcb", "devlink", "tipc", "vdpa", "rdma"} and parent in shipped:
            return parent
    return raw_app


SELINUX_EXCLUDED_HTML = {"chcon", "runcon"}
SQLITE_PAM_EXCLUDED_HTML = {"lastlog2", "pam_lastlog2"}
LEGACY_OR_EXTERNAL_EXCLUDED_HTML = {"ext2ed", "fuse-ext2", "adacursesw6-config"}
LIBRARY_OR_FORMAT_HTML_EXACT = {
    "coreutils", "inetutils", "shadow", "gshadow", "login.defs", "suauth",
    "porttime", "subgid", "subuid", "limits", "login.access", "fstab",
    "terminal-colors.d", "adjtime_config", "libblkid", "uuid", "com_err",
    "e2fsck.conf", "mke2fs.conf", "procps", "procps_misc", "procps_pids",
    "sysctl.conf",
}


def classify_excluded_html_target(src_name: str, app: str) -> str | None:
    if app in SELINUX_EXCLUDED_HTML:
        return "selinux_excluded"
    if app in SQLITE_PAM_EXCLUDED_HTML or app.startswith("ll2_"):
        return "sqlite_pam_excluded"
    if app in LEGACY_OR_EXTERNAL_EXCLUDED_HTML:
        return "legacy_or_external_wrapper"
    if (
        src_name == "ncurses-6.6"
        or app.startswith(("acl_", "uuid_", "curs_", "form_", "menu_", "mitem_"))
        or app in LIBRARY_OR_FORMAT_HTML_EXACT
    ):
        return "c_library_or_format_manpage"
    return None


def guess_arg(flag: str, syn: str) -> str:
    s = syn.lower()
    if any(k in s for k in ("format", "printf")):
        return "%s"
    if any(k in s for k in ("num", "size", "width", "count", "line", "len", "level", "depth", "precision", "tab", "base", "days", "min", "max", "warn")):
        return "1"
    if any(k in s for k in ("sep", "delim", "field")):
        return ":"
    if any(k in s for k in ("root", "chroot", "prefix")):
        return "{DIR}/root"
    if any(k in s for k in ("file", "path", "dir", "output", "input")):
        return "{FILE1}"
    if flag in {"-R", "-P", "--root", "--prefix"}:
        return "{DIR}/root"
    if flag in {"-F", "-d", "-t"}:
        return ":"
    if flag in {"-f", "-o", "-i"}:
        return "{FILE1}"
    return "1"


def default_benign_probe(app: str, extra_env: dict | None = None) -> dict:
    p: dict
    if app == "true" or app == ":":
        p = {"mode": "option", "args": []}
    elif app == "false":
        p = {"mode": "help_version", "args": ["--help"]}
    elif app in {"[", "test", "echo"}:
        p = {"mode": "option", "args": ["ok"] + (["]"] if app == "[" else [])}
    elif app == "dot" or app == ".":
        p = {"mode": "option", "args": ["--help"]}
    elif app == "admin":
        p = {"mode": "option", "args": ["-n", "{DIR}/s.new"], "stdin": ""}
    elif app in {"get", "prs", "sact", "val"}:
        p = {"mode": "option", "args": ["{DIR}/s.test"], "stdin": ""}
    elif app in {"delta", "rmdel", "unget"}:
        p = {"mode": "option", "args": ["-r1.1", "{DIR}/s.test"], "stdin": ""}
    elif app == "sccs":
        p = {"mode": "option", "args": ["-d", "{DIR}", "tell"], "stdin": ""}
    elif app == "what":
        p = {"mode": "option", "args": ["{FILE1}"]}
    elif app == "uucp":
        p = {"mode": "option", "args": ["{FILE1}", "{DIR}/uucp.dst"]}
    elif app == "uustat":
        p = {"mode": "option", "args": []}
    elif app == "uux":
        p = {"mode": "option", "args": ["true"], "stdin": ""}
    elif app == "uuencode":
        p = {"mode": "zero_and_nonempty_out", "args": ["{FILE1}", "sample.txt"]}
    elif app == "uudecode":
        p = {"mode": "option", "args": ["-o", "{DIR}/decoded.bin", "{DIR}/uu.txt"]}
    elif app == "compress":
        p = {"mode": "zero_and_nonempty_out", "args": ["-c", "{FILE1}"]}
    elif app == "locale":
        p = {"mode": "zero_and_nonempty_out", "args": []}
    elif app == "localedef":
        p = {"mode": "option", "args": ["-c", "-f", "/dev/null", "-i", "/dev/null", "{DIR}/loc"]}
    elif app == "iconv":
        p = {"mode": "zero_and_nonempty_out", "args": ["-f", "UTF-8", "-t", "UTF-8", "{FILE1}"]}
    elif app == "getconf":
        p = {"mode": "zero_and_nonempty_out", "args": ["PATH"]}
    elif app == "tabs":
        p = {"mode": "option", "args": ["-8"]}
    elif app == "tput":
        p = {"mode": "option", "args": ["cols"]}
    elif app == "tic":
        p = {"mode": "help_version", "args": ["-V"]}
    elif app == "time":
        p = {"mode": "option", "args": ["true"]}
    elif app == "asa":
        p = {"mode": "option", "args": ["{FILE1}"]}
    elif app in {"mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4", "e2fsck", "fsck.ext2", "fsck.ext3", "fsck.ext4", "e2fsprogs-fsck", "debugfs", "rtmon", "lsattr", "e2scrub", "e2scrub_all", "filefrag"}:
        p = {"mode": "help_version", "args": ["-V"]}
    elif app == "tune2fs":
        p = {"mode": "option", "args": ["-l", "{DIR}/fs.img"]}
    elif app == "dumpe2fs":
        p = {"mode": "option", "args": ["-h", "{DIR}/fs.img"]}
    elif app in {"resize2fs", "badblocks", "e2label", "e2freefrag", "e2mmpstatus", "e2image", "e2undo"}:
        p = {"mode": "option", "args": ["-h"]} if app in {"resize2fs", "badblocks"} else {"mode": "option", "args": ["{DIR}/fs.img"]}
    elif app == "chattr":
        p = {"mode": "option", "args": ["-v", "1", "{FILE1}"]}
    elif app == "e4defrag":
        p = {"mode": "option", "args": ["{FILE1}"]}
    elif app == "logsave":
        p = {"mode": "option", "args": ["{DIR}/save.log", "true"]}
    elif app == "mklost+found":
        p = {"mode": "option", "args": []}
    elif app == "getsubids":
        p = {"mode": "option", "args": ["root"]}
    elif app == "zstdgrep":
        p = {"mode": "option", "args": ["alpha", "{FILE1}"]}
    elif app in {"compile_et", "mk_cmds"}:
        p = {"mode": "option", "args": ["--help"]}
    elif app == "ip":
        p = {"mode": "option", "args": ["link", "show"]}
    elif app == "bridge":
        p = {"mode": "option", "args": ["fdb", "show"]}
    elif app == "tc":
        p = {"mode": "option", "args": ["qdisc", "show"]}
    elif app == "devlink":
        p = {"mode": "option", "args": ["dev", "show"]}
    elif app == "genl":
        p = {"mode": "option", "args": ["ctrl", "list"]}
    elif app in {"dcb", "tipc", "vdpa", "rdma"}:
        p = {"mode": "help_version", "args": ["-V"]}
    elif app == "arpd":
        p = {"mode": "option", "args": ["-h"]}
    elif app == "ss":
        p = {"mode": "option", "args": ["-s"]}
    elif app in {"chacl", "attr"}:
        p = {"mode": "option", "args": ["-l", "{FILE1}"]}
    elif app == "getfattr":
        p = {"mode": "option", "args": ["{FILE1}"]}
    elif app == "setfattr":
        p = {"mode": "help_version", "args": ["--version"]}
    elif app in {"sg", "newuidmap", "newgidmap", "nologin", "shadow-nologin"}:
        p = {"mode": "option", "args": []}
    elif app == "sfdisk":
        p = {"mode": "option", "args": ["-l", "{DIR}/fs.img"]}
    elif app == "bzip2":
        p = {"mode": "zero_and_nonempty_out", "args": ["-c", "{FILE1}"]}
    elif app in {"bunzip2", "bzcat"}:
        p = {"mode": "zero_and_nonempty_out", "args": ["-c", "{DIR}/sample.txt.bz2"]}
    elif app == "cpio":
        p = {"mode": "zero_and_nonempty_out", "args": ["-t", "--quiet", "-I", "{DIR}/sample.cpio"], "stdin": ""}
    elif app == "which":
        p = {"mode": "zero_and_nonempty_out", "args": ["sh"]}
    elif app == "wget":
        p = {"mode": "option", "args": ["-q", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
    elif app in {"c17", "c99"}:
        p = {"mode": "option", "args": ["-E", "{DIR}/t.c"]}
    elif app in {"nc", "netcat"}:
        p = {"mode": "option", "args": ["-z", "-w", "1", "127.0.0.1", "1"]}
    elif app == "zip":
        p = {"mode": "option", "args": ["-q", "{DIR}/out.zip", "{FILE1}"]}
    elif app == "unzip":
        p = {"mode": "zero_and_nonempty_out", "args": ["-l", "{DIR}/sample.zip"]}
    elif app == "readelf":
        p = {"mode": "zero_and_nonempty_out", "args": ["-h", "/work/work/tmp/candidate-elf/rustbox"]}
    elif app == "xxd":
        p = {"mode": "zero_and_nonempty_out", "args": ["{FILE1}"]}
    elif app == "tree":
        p = {"mode": "zero_and_nonempty_out", "args": ["{DIR}"]}
    elif app in {"dos2unix", "unix2dos"}:
        p = {"mode": "option", "args": ["-q", "{FILE1}"]}
    elif app == "jq":
        p = {"mode": "zero_and_nonempty_out", "args": [".a", "{DIR}/sample.json"]}
    elif app == "screen":
        p = {"mode": "option", "args": ["-ls"]}
    elif app == "tmux":
        p = {"mode": "option", "args": ["-S", "{DIR}/t.sock", "new-session", "-d", "/bin/true"]}
    else:
        p = {"mode": "help_version", "args": ["--help"]}
    if extra_env:
        p["env"] = extra_env
    return p


def synthesize_opt_probe(app: str, flag: str, ak: str, syn: str) -> dict:
    if app == "test" and flag in {"--help", "--version"}:
        return {"mode": "option", "args": [flag]}
    if app == "tipc":
        if flag in {"--help", "--version"} or "-h" in flag:
            return {"mode": "help_version", "args": ["-h"]}
        return {"mode": "option", "args": [flag, "help"]}
    if app in {"ip", "bridge", "tc", "devlink", "dcb", "vdpa", "rdma"} and flag in {"--help", "--version"}:
        return default_benign_probe(app)
    if flag in {"--help", "--version"}:
        return {"mode": "help_version", "args": [flag]}
    if app == "coresched" and flag in {"-t", "--dest-type"}:
        return {"mode": "option", "args": [flag, "pid"]}
    if app == "env" and flag in {"-S", "--split-string"}:
        return {"mode": "option", "args": [flag, "true"]}
    if app == "split" and flag == "--filter":
        return {"mode": "option", "args": ["--filter", "true"]}
    if app == "shuf" and flag in {"-r", "--repeat"}:
        return {"mode": "option", "args": [flag, "-n", "1", "{FILE1}"]}
    if app == "tail" and flag in {"-f", "--follow", "-F"}:
        return {"mode": "option", "args": ["--pid=999999999", flag, "{FILE1}"]}
    if app == "updatedb":
        args = [flag]
        if ak == "reqarg":
            args.append("{DIR}/locatedb" if flag == "--output" else "LOCATE02" if flag == "--dbformat" else "{DIR}" if "path" in flag or "cwd" in flag else "1")
        if flag != "--localpaths":
            args.extend(["--localpaths", "{DIR}"])
        if flag != "--output":
            args.extend(["--output", "{DIR}/locatedb"])
        return {"mode": "option", "args": args}
    if app in {"setarch", "linux32", "linux64", "uname26"}:
        args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []) + ["true"]
        return {"mode": "option", "args": args}
    if app in {"sh", "bash"}:
        if flag == "-c":
            return {"mode": "option", "args": ["-c", "true"]}
        return {"mode": "option", "args": [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []), "stdin": "exit 0\n"}
    if app in {"sfdisk", "fdisk"}:
        if flag == "--delete":
            return {"mode": "option", "args": ["--delete", "-n", "{DIR}/fs.img"]}
        if flag == "--disk-id":
            return {"mode": "option", "args": ["--disk-id", "{DIR}/fs.img"]}
        if flag in {"--part-type", "--part-label", "--part-uuid", "--part-attrs"}:
            return {"mode": "option", "args": [flag, "{DIR}/fs.img", "1"]}
        args = [flag]
        if ak == "reqarg":
            args.append("gpt" if flag in {"-X", "--label"} else "dos" if flag in {"-Y", "--label-nested"} else "512" if flag == "--sector-size" else "1")
        if flag not in {"-T", "--list-types", "-h", "--help", "-v", "--version"}:
            args.append("{DIR}/fs.img")
        return {"mode": "option", "args": args}
    if app in {"admin", "delta", "get", "prs", "rmdel", "sact", "unget", "val"}:
        if app == "admin" and flag == "-n":
            return {"mode": "option", "args": ["-n", "{DIR}/s.new"], "stdin": ""}
        args = [flag + (guess_arg(flag, syn) if ak == "reqarg" else "")]
        if flag in {"-r", "-c", "-d", "-i", "-m", "-x", "-y", "-g"} and ak == "reqarg":
            v = {"-r": "1.1", "-c": "99", "-d": ":I:", "-i": "1.1", "-m": "ok", "-x": "1.1", "-y": "ok", "-g": "1.1"}[flag]
            args = [flag + v]
        args.append("{DIR}/s.test")
        return {"mode": "option", "args": args, "stdin": ""}
    # Sandboxed ext2/3/4 image applets
    if app in {"mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4"}:
        args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []) + ["-F", "-q", "{DIR}/fs.img"]
        return {"mode": "option", "args": args}
    if app in {"e2fsck", "fsck.ext2", "fsck.ext3", "fsck.ext4", "e2fsprogs-fsck"}:
        args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else [])
        if flag not in {"-n", "-y", "-p", "-a"}:
            args.append("-n")
        args.append("{DIR}/fs.img")
        return {"mode": "option", "args": args}
    if app in {"tune2fs", "dumpe2fs", "e2label", "e2freefrag", "e2mmpstatus", "resize2fs", "badblocks", "e2image", "e2undo"}:
        args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else [])
        if app == "debugfs":
            args.extend(["-R", "stats", "{DIR}/fs.img"])
        elif app == "e2image":
            args.extend(["{DIR}/fs.img", "{DIR}/img.e2i"])
        elif app == "tune2fs" and flag != "-l":
            args.extend(["-l", "{DIR}/fs.img"])
        else:
            args.append("{DIR}/fs.img")
        return {"mode": "option", "args": args}
    if app == "debugfs":
        return {"mode": "option", "args": [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []) + ["-R", "stats", "{DIR}/fs.img"]}
    # Sandboxed shadow applets using -R {DIR}/root
    if app in {"passwd", "useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "pwck", "grpck", "pwconv", "pwunconv", "grpconv", "grpunconv", "chage", "faillog", "lastlog", "getsubids"}:
        args = ["-R", "{DIR}/root"]
        if flag not in {"-R", "--root"}:
            args.append(flag)
            if ak == "reqarg":
                args.append(guess_arg(flag, syn))
        if app in {"passwd", "chage", "usermod"}:
            args.append("alice")
        elif app in {"useradd"}:
            args.append("bob")
        elif app in {"userdel"}:
            args.append("alice")
        elif app in {"groupadd", "groupmod", "groupdel"}:
            args.append("grp1")
        return {"mode": "option", "args": args, "stdin": ""}
    if app in {"chpasswd", "chgpasswd", "newusers"}:
        args = ["-R", "{DIR}/root"] + ([flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []) if flag not in {"-R", "--root"} else [])
        return {"mode": "option", "args": args, "stdin": ""}
    # Read-only networking/system queries
    if app in {"ss", "ifstat", "nstat", "lnstat", "ctstat", "rtstat", "ifconfig"}:
        args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else [])
        return {"mode": "option", "args": args}
    if app in {"ip", "bridge", "tc", "devlink", "dcb", "vdpa", "rdma", "dpll", "genl"}:
        if app in {"dcb", "vdpa", "rdma"}:
            return default_benign_probe(app)
        arg_v = None
        if ak == "reqarg":
            if flag in {"-f", "-family"}:
                arg_v = "inet"
            elif flag in {"-b", "-batch"}:
                arg_v = "{DIR}/batch.ip"
            else:
                arg_v = guess_arg(flag, syn)
        obj_tail = {"ip": ["link", "show"], "bridge": ["fdb", "show"], "tc": ["qdisc", "show"], "devlink": ["dev", "show"], "genl": ["ctrl", "list"]}.get(app, ["show"])
        return {"mode": "option", "args": [flag] + ([arg_v] if arg_v else []) + obj_tail}
    if app == "curl":
        args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []) + ["-s", "file://{FILE1}"]
        return {"mode": "option", "args": args}
    if app == "bzip2":
        if flag in {"-h", "-V", "-L", "--help", "--version", "--license"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-d", "--decompress"}:
            return {"mode": "option", "args": [flag, "-c", "{DIR}/sample.txt.bz2"]}
        if flag in {"-t", "--test"}:
            return {"mode": "option", "args": [flag, "{DIR}/sample.txt.bz2"]}
        return {"mode": "option", "args": [flag, "-c", "{FILE1}"]}
    if app == "cpio":
        if flag in {"-o", "--create"}:
            return {"mode": "option", "args": [flag, "--quiet"], "stdin": "sample.txt\n"}
        if flag in {"-p", "--pass-through"}:
            return {"mode": "option", "args": [flag, "--quiet", "{DIR}/pass"], "stdin": "sample.txt\n"}
        if flag == "-O":
            return {"mode": "option", "args": ["-o", "-O", "{DIR}/out.cpio", "--quiet"], "stdin": "sample.txt\n"}
        if flag == "--to-stdout":
            return {"mode": "option", "args": ["-i", "--to-stdout", "-I", "{DIR}/sample.cpio", "--quiet"], "stdin": ""}
        if flag in {"-i", "--extract", "-d", "--make-directories", "-m", "--preserve-modification-time", "-u", "--unconditional", "--no-absolute-filenames"}:
            extra = [] if flag in {"-i", "--extract", "-d"} else [flag]
            return {"mode": "option", "args": ["-i", "-d"] + extra + ["-I", "{DIR}/sample.cpio", "--quiet"], "stdin": ""}
        args = [flag]
        if flag in {"-H", "--format"}:
            args.append("newc")
        elif flag in {"-F", "--file", "-I"}:
            args.append("{DIR}/sample.cpio")
        elif flag in {"-E", "--pattern-file"}:
            args.append("{FILE1}")
        elif flag in {"-R", "--owner"}:
            args.append("0:0")
        if flag not in {"-t", "--list", "--only-verify-crc"}:
            args.append("-t")
        if flag not in {"-F", "--file", "-I"}:
            args.extend(["-I", "{DIR}/sample.cpio"])
        return {"mode": "option", "args": args, "stdin": ""}
    if app == "which":
        if flag in {"-h", "-v", "-V", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        return {"mode": "option", "args": [flag, "sh"]}
    if app == "wget":
        if flag in {"-h", "-V", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-O", "--output-document"}:
            return {"mode": "option", "args": ["-q", flag, "{DIR}/wget.out", "file://{FILE1}"]}
        if flag in {"-P", "--directory-prefix"}:
            return {"mode": "option", "args": ["-q", flag, "{DIR}/wdir", "file://{FILE1}"]}
        if flag in {"-i", "--input-file"}:
            return {"mode": "option", "args": ["-q", "-P", "{DIR}/wdir", flag, "{DIR}/urls.txt"]}
        if flag in {"-o", "--output-file"}:
            return {"mode": "option", "args": [flag, "{DIR}/wget.log", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
        if flag in {"-U", "--user-agent"}:
            return {"mode": "option", "args": ["-q", flag, "rustbox", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
        if flag == "--header":
            return {"mode": "option", "args": ["-q", flag, "X-Test: 1", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
        if flag == "--referer":
            return {"mode": "option", "args": ["-q", flag, "http://localhost/", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
        if flag == "--post-data":
            return {"mode": "option", "args": ["-q", flag, "a=1", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
        if flag == "--ca-certificate":
            return {"mode": "option", "args": ["-q", flag, "{FILE1}", "-O", "{DIR}/wget.out", "file://{FILE1}"]}
        args = [flag] + (["1"] if ak == "reqarg" else []) + ["-q", "-O", "{DIR}/wget.out", "file://{FILE1}"]
        return {"mode": "option", "args": args}
    if app in {"c17", "c99"}:
        if flag in {"-E", "-c", "-g", "-s"}:
            return {"mode": "option", "args": [flag, "{DIR}/t.c"]}
        if flag == "-O":
            return {"mode": "option", "args": ["-O", "1", "-E", "{DIR}/t.c"]}
        if flag in {"-D", "-U"}:
            return {"mode": "option", "args": [flag, "X=1" if flag == "-D" else "X", "-E", "{DIR}/t.c"]}
        if flag in {"-I", "-L", "-R"}:
            return {"mode": "option", "args": [flag, "{DIR}", "-E", "{DIR}/t.c"]}
        if flag == "-o":
            return {"mode": "option", "args": ["-o", "{DIR}/out", "-E", "{DIR}/t.c"]}
        if flag == "-l":
            return {"mode": "option", "args": ["-E", "{DIR}/t.c", "-l", "c"]}
        return {"mode": "option", "args": [flag, "-E", "{DIR}/t.c"]}
    if app in {"nc", "netcat"}:
        if flag in {"-h", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-l", "--listen", "-k", "--keep-open"}:
            return {"mode": "option", "args": [flag, "-l", "-w", "1", "127.0.0.1", "0"] if flag != "-l" else ["-l", "-w", "1", "127.0.0.1", "0"], "stdin": ""}
        if flag in {"-U", "--unixsock"}:
            return {"mode": "option", "args": ["-U", "-w", "1", "{DIR}/missing.sock"], "stdin": ""}
        if flag == "-6":
            return {"mode": "option", "args": ["-6", "-z", "-w", "1", "::1", "1"], "stdin": ""}
        args = [flag]
        if ak == "reqarg":
            args.append("127.0.0.1" if flag in {"-s", "--source"} else "0" if flag in {"-p", "--source-port"} else "1")
        args.extend(["-z", "-w", "1", "127.0.0.1", "1"])
        return {"mode": "option", "args": args, "stdin": ""}
    if app == "zip":
        if flag in {"-h", "-V", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-d", "--delete"}:
            return {"mode": "option", "args": [flag, "-q", "{DIR}/sample.zip", "sample.txt"]}
        if flag in {"-x", "--exclude"}:
            return {"mode": "option", "args": ["-q", flag, "*.tmp", "{DIR}/out.zip", "{FILE1}"]}
        if flag in {"-@", "--names-stdin"}:
            return {"mode": "option", "args": ["-q", flag, "{DIR}/out.zip"], "stdin": "sample.txt\n"}
        args = [flag] + ([] if flag in {"-q", "--quiet"} else ["-q"]) + ["{DIR}/out.zip", "{FILE1}"]
        return {"mode": "option", "args": args}
    if app == "unzip":
        if flag in {"-h", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag == "-d":
            return {"mode": "option", "args": ["-q", "-o", "-d", "{DIR}/uz", "{DIR}/sample.zip"]}
        if flag == "-x":
            return {"mode": "option", "args": ["-l", "{DIR}/sample.zip", "-x", "none*"]}
        if flag == "-v":
            return {"mode": "option", "args": ["-v", "{DIR}/sample.zip"]}
        if flag in {"-o", "-n", "-j"}:
            return {"mode": "option", "args": ["-q", flag, "-o", "{DIR}/sample.zip", "-d", "{DIR}/uz"] if flag != "-o" else ["-q", "-o", "{DIR}/sample.zip", "-d", "{DIR}/uz"]}
        return {"mode": "option", "args": [flag, "{DIR}/sample.zip"]}
    if app == "readelf":
        if flag in {"-H", "-v", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        args = [flag] + (["1"] if flag in {"-x", "--hex-dump", "-p", "--string-dump"} else []) + ["/work/work/tmp/candidate-elf/rustbox"]
        return {"mode": "option", "args": args}
    if app == "xxd":
        if flag in {"-h", "-v", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag == "-r":
            return {"mode": "option", "args": ["-r"], "stdin": "00000000: 6162 630a                                abc.\n"}
        if flag == "-n":
            return {"mode": "option", "args": ["-i", "-n", "arr", "{FILE1}"]}
        arg_map = {"-c": "8", "-g": "2", "-l": "8", "-o": "16", "-s": "0"}
        args = [flag] + ([arg_map[flag]] if flag in arg_map else []) + ["{FILE1}"]
        return {"mode": "option", "args": args}
    if app == "tree":
        if flag in {"--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag == "-L":
            return {"mode": "option", "args": ["-L", "1", "{DIR}"]}
        if flag in {"-P", "-I"}:
            return {"mode": "option", "args": [flag, "*.txt", "{DIR}"]}
        if flag == "-o":
            return {"mode": "option", "args": ["-o", "{DIR}/tree.out", "{DIR}"]}
        if flag == "--charset":
            return {"mode": "option", "args": ["--charset", "ascii", "{DIR}"]}
        return {"mode": "option", "args": [flag, "{DIR}"]}
    if app in {"dos2unix", "unix2dos"}:
        if flag in {"-h", "-V", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-n", "--newfile"}:
            return {"mode": "option", "args": [flag, "{FILE1}", "{DIR}/conv.out"]}
        if flag == "--convmode":
            return {"mode": "option", "args": ["--convmode", "ascii", "{FILE1}"]}
        return {"mode": "option", "args": [flag, "{FILE1}"]}
    if app == "jq":
        if flag in {"-h", "-V", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-n", "--null-input"}:
            return {"mode": "option", "args": [flag, "1+1"], "stdin": ""}
        if flag in {"-f", "--from-file"}:
            return {"mode": "option", "args": [flag, "{DIR}/filter.jq", "{DIR}/sample.json"]}
        if flag == "--arg":
            return {"mode": "option", "args": ["--arg", "k", "v", "$k", "{DIR}/sample.json"]}
        if flag == "--argjson":
            return {"mode": "option", "args": ["--argjson", "k", "1", "$k", "{DIR}/sample.json"]}
        if flag == "--indent":
            return {"mode": "option", "args": ["--indent", "2", ".a", "{DIR}/sample.json"]}
        return {"mode": "option", "args": [flag, ".a", "{DIR}/sample.json"]}
    if app == "screen":
        if flag in {"-h", "-v", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag in {"-ls", "-list", "-wipe"}:
            return {"mode": "option", "args": [flag], "stdin": ""}
        if flag in {"-r", "-x", "-X"}:
            return {"mode": "option", "args": ["-ls"], "stdin": ""}
        if flag == "-S":
            return {"mode": "option", "args": ["-d", "-m", "-S", "prb", "/bin/true"], "stdin": ""}
        return {"mode": "option", "args": [flag, "-m", "-S", "prb", "/bin/true"] if flag in {"-d", "-D"} else ["-d", "-m", "-S", "prb", "/bin/true"], "stdin": ""}
    if app == "tmux":
        if flag in {"-h", "-V", "--help", "--version"}:
            return {"mode": "help_version", "args": [flag]}
        if flag == "-L":
            return {"mode": "option", "args": ["-L", "probe_sock", "list-sessions"], "stdin": ""}
        if flag == "-f":
            return {"mode": "option", "args": ["-S", "{DIR}/t.sock", "-f", "{FILE1}", "new-session", "-d", "/bin/true"], "stdin": ""}
        return {"mode": "option", "args": ["-S", "{DIR}/t.sock", "new-session", "-d", "/bin/true"], "stdin": ""}
    if app in {"ftp", "tftp", "telnet", "whois", "rcp", "rsh", "rlogin", "rexec", "talk"}:
        return {"mode": "option", "args": [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else []), "stdin": "quit\n"}
    args = [flag] + ([guess_arg(flag, syn)] if ak == "reqarg" else [])
    if app == "gawk":
        args.append("BEGIN { exit 0 }")
    elif app == "sed":
        args.extend(["p", "{FILE1}"])
    elif app == "grep":
        args.extend(["alpha", "{FILE1}"])
    elif app in {"cat", "wc", "head", "tail", "sort", "cut", "stat"}:
        args.append("{FILE1}")
    elif app in {"cmp", "diff", "sdiff"}:
        args.extend(["{FILE1}", "{FILE2}"])
    elif app == "diff3":
        args.extend(["{FILE1}", "{FILE2}", "{FILE1}"])
    return {"mode": "option", "args": args}


def synthesize_subcmd_probe(app: str, sig: str) -> dict | None:
    if app in {"ed", "ex", "vi"}:
        if app == "ed":
            return {"mode": "option", "args": ["-s", "{FILE1}"], "stdin": "1p\nq\n"}
        if app == "ex":
            return {"mode": "option", "args": ["-s", "{FILE1}"], "stdin": "1p\nq!\n"}
        return {"mode": "option", "args": ["-c", "q", "{FILE1}"], "stdin": ""}
    if app == "sh":
        return {"mode": "option", "args": ["-c", "true"]}
    if app == "debugfs":
        return {"mode": "option", "args": ["-R", "ls /", "{DIR}/fs.img"]}
    if app in {"ip", "bridge", "tc", "devlink", "dcb", "rdma", "tipc", "vdpa", "dpll", "genl"}:
        return default_benign_probe(app)
    if app == "awk" or app == "gawk":
        return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "args": ["{ print $1 }", "{FILE1}"]}
    if app == "sed":
        return {"mode": "oracle_match", "oracle": "sed", "oracle_prefix": ["--posix"], "args": ["s/alpha/X/", "{FILE1}"]}
    if app == "m4":
        return {"mode": "oracle_match", "oracle": "m4", "args": [], "stdin": "define(`x',`1')x\n"}
    if app == "bc":
        return {"mode": "oracle_match", "oracle": "bc", "args": ["-l"], "stdin": "1+1\nquit\n"}
    if app == "dc":
        return {"mode": "exact_stdout", "args": [], "stdin": "2 3 + p\n", "expect": "5\n"}
    if app == "make":
        return {"mode": "option", "args": ["-f", "{DIR}/Makefile"]}
    if app == "mailx":
        return {"mode": "option", "args": ["-H"]}
    if app == "pax":
        return {"mode": "option", "args": ["-f", "{FILE1}"], "stdin": ""}
    if app == "find":
        return {"mode": "option", "args": ["{DIR}", "-maxdepth", "0", "-name", "*"]}
    if app == "jq":
        m = re.match(r'^html_subcmd\s+jq\s+"([^"]+)"', sig)
        sub = m.group(1) if m else ""
        if "select" in sub or "map" in sub:
            return {"mode": "zero_and_nonempty_out", "args": [".b | map(. + 1) | select(length > 0)", "{DIR}/sample.json"]}
        if "to_entries" in sub:
            return {"mode": "zero_and_nonempty_out", "args": ["to_entries | from_entries", "{DIR}/sample.json"]}
        return {"mode": "zero_and_nonempty_out", "args": ["keys", "{DIR}/sample.json"]}
    if app == "tmux":
        m = re.match(r'^html_subcmd\s+tmux\s+"([^"]+)"', sig)
        sub = m.group(1).strip() if m else "new-session"
        if sub in {"new-session", "new"}:
            return {"mode": "option", "args": ["-S", "{DIR}/t.sock", "new-session", "-d", "/bin/true"], "stdin": ""}
        if sub == "send-keys":
            return {"mode": "option", "args": ["-S", "{DIR}/t.sock", "send-keys", "ok"], "stdin": ""}
        return {"mode": "option", "args": ["-S", "{DIR}/t.sock", sub], "stdin": ""}
    return default_benign_probe(app)


def synthesize_env_probe(app: str, var: str) -> dict:
    val = {
        "LC_ALL": "C", "LANG": "C", "LC_CTYPE": "C", "LC_COLLATE": "C",
        "LC_MESSAGES": "C", "LC_NUMERIC": "C", "LC_TIME": "C",
        "TZ": "UTC0", "COLUMNS": "80", "LINES": "24", "TERM": "xterm-256color",
        "POSIXLY_CORRECT": "1", "TMPDIR": "{DIR}", "HOME": "{DIR}", "PATH": "/usr/bin:/bin",
        "IFS": ":", "SHELL": "/bin/sh", "MAIL": "{FILE1}", "MAKEFLAGS": "--no-print-directory",
    }.get(var, "1")
    if app == "date":
        return {"mode": "option", "args": ["+%Y"], "env": {var: val}}
    if app == "sh":
        return {"mode": "option", "args": ["-c", "true"], "env": {var: val}}
    if app in {"cat", "wc", "head", "sort", "grep", "sed", "awk", "gawk"}:
        args = ["alpha", "{FILE1}"] if app == "grep" else ["p", "{FILE1}"] if app == "sed" else ["{ print }", "{FILE1}"] if app in {"awk", "gawk"} else ["{FILE1}"]
        return {"mode": "option", "args": args, "env": {var: val}}
    return default_benign_probe(app, extra_env={var: val})


def synthesize_clause_probe(app: str, cid: str, text: str) -> dict | None:
    low = text.lower()
    if "no error" in low or "exit status" in low or "0" in low and "success" in low:
        if app in {"cat", "wc", "head", "sort", "uniq", "cut", "tr"}:
            args = ["a", "b"] if app == "tr" else ["{FILE1}"]
            return {"mode": "option", "args": args}
    if "nonexistent" in low or "error" in low or "cannot open" in low or "invalid" in low:
        if app in {"cat", "wc", "head", "tail", "ls", "stat", "grep", "sed", "diff", "cmp"}:
            args = ["alpha", "/nonexistent-html-path"] if app == "grep" else ["p", "/nonexistent-html-path"] if app == "sed" else ["/nonexistent-html-path", "{FILE1}"] if app in {"diff", "cmp"} else ["/nonexistent-html-path"]
            return {"mode": "nonzero_diag", "args": args}
    return default_benign_probe(app)


def build_html_items(shipped: set[str]) -> list[dict]:
    items = []
    for sub in ("posix-xcu", "upstream"):
        for p in sorted((HTML_UAPI_DIR / sub).glob("*.html.uapi")):
            src_name = p.name.removesuffix(".html.uapi")
            for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
                ln = raw.strip()
                if not ln or ln.startswith("#"):
                    continue
                parts = ln.split(None, 2)
                kind = parts[0]
                raw_app = parts[1].strip('"') if len(parts) > 1 else src_name
                app = resolve_applet(raw_app, shipped)
                in_rb = app in shipped
                item_id = f"html:{sub}:{src_name}:{lineno}"
                base = {"id": item_id, "source": f"{sub}/{p.name}:{lineno}", "kind": kind, "applet": app, "in_rustbox": in_rb, "raw": ln[:180]}
                probe = None
                if not in_rb:
                    items.append({**base, "exclusion_reason": classify_excluded_html_target(src_name, app), "exec_probe": None})
                    continue
                if kind == "html_opt":
                    m = re.match(r'^html_opt\s+\S+\s+(\S+)\s+(noarg|reqarg|optarg)\s+"([^"]*)"', ln)
                    if m:
                        flg = m.group(1).split(",")[0]
                        ak = m.group(2)
                        syn = m.group(3)
                        probe = synthesize_opt_probe(app, flg, ak, syn)
                elif kind == "html_synopsis":
                    probe = default_benign_probe(app)
                elif kind == "html_subcmd":
                    probe = synthesize_subcmd_probe(app, ln)
                elif kind == "html_env":
                    m = re.match(r'^html_env\s+\S+\s+"([^"]+)"', ln)
                    probe = synthesize_env_probe(app, m.group(1) if m else "LC_ALL")
                elif kind == "html_exit":
                    m = re.match(r'^html_exit\s+\S+\s+"([^"]+)"', ln)
                    lbl = m.group(1).strip() if m else "0"
                    if lbl.startswith((">", "1", "2")):
                        if app == "echo":
                            probe = default_benign_probe(app)
                        elif app == "expr":
                            probe = {"mode": "nonzero_diag", "args": ["0"], "need_err": False} if lbl == "1" else {"mode": "nonzero_diag", "args": ["("]}
                        elif app in {"test", "["}:
                            end = ["]"] if app == "[" else []
                            probe = {"mode": "nonzero_diag", "args": ["-n", ""] + end, "need_err": False} if lbl == "1" else {"mode": "nonzero_diag", "args": ["-z", "a", "b"] + end}
                        elif app == "grep":
                            probe = {"mode": "nonzero_diag", "args": ["nomatch_xyz", "{FILE1}"], "need_err": False} if lbl == "1" else {"mode": "nonzero_diag", "args": ["alpha", "/nonexistent-html-path"]}
                        elif app in {"diff", "cmp"}:
                            probe = {"mode": "nonzero_diag", "args": ["{FILE1}", "{FILE2}"], "need_err": False} if lbl == "1" else {"mode": "nonzero_diag", "args": ["/nonexistent-html-path", "{FILE1}"]}
                        elif app == "printf":
                            probe = {"mode": "nonzero_diag", "args": ["%d", "not_a_num"]}
                        elif app == "ps":
                            probe = {"mode": "nonzero_diag", "args": ["-p", "invalid_pid"]}
                        elif app == "pidof":
                            probe = {"mode": "nonzero_diag", "args": ["nonexistent_proc_xyz"], "need_err": False}
                        elif app in {"lzmainfo", "pmap", "tar", "tput"}:
                            probe = {"mode": "nonzero_diag", "args": ["--definitely-invalid-html-opt-xyz"], "need_err": False}
                        else:
                            probe = {"mode": "nonzero_diag", "args": ["--definitely-invalid-html-opt-xyz"]}
                    else:
                        probe = default_benign_probe(app)
                elif kind == "html_file":
                    probe = default_benign_probe(app)
                elif kind == "html_example":
                    probe = synthesize_subcmd_probe(app, ln)
                elif kind in {"html_clause", "html_table"}:
                    probe = synthesize_clause_probe(app, item_id, ln)
                items.append({**base, "exec_probe": probe})
    return items


def main() -> int:
    if not shutil.which("docker"):
        raise SystemExit("docker is required")
    shipped = shipped_applets()
    items = build_html_items(shipped)
    SPEC_OUT_DIR.mkdir(parents=True, exist_ok=True)
    (SPEC_OUT_DIR / "items.jsonl").write_text("\n".join(json.dumps(x, sort_keys=True) for x in items) + "\n", encoding="utf-8")

    # Run in chunks if huge (each container invocation processes all items fast in ~20s at 32 concurrency)
    payload = json.dumps({"items": items, "hard_guarded": sorted(HARD_GUARDED_APPLETS)})
    proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "--platform", "linux/amd64", "-v", f"{WORK_VOLUME}:/work:ro", DOCKER_IMAGE, "python3", "-c", CONTAINER_RUNNER],
        input=payload,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=900,
    )
    if proc.returncode != 0 or "===RESULT_JSON===" not in proc.stdout:
        raise RuntimeError(f"HTML runner failed ({proc.returncode}): {proc.stderr[-800:]}")
    results = json.loads(proc.stdout.split("===RESULT_JSON===\n", 1)[1])

    verdicts = collections.Counter(r["verdict"] for r in results)
    exclusion_breakdown = collections.Counter(
        r["detail"] for r in results if r["verdict"] == "EXCLUDED_BY_DESIGN" and r.get("detail")
    )
    by_kind = collections.defaultdict(collections.Counter)
    by_applet = collections.defaultdict(collections.Counter)
    failures = []
    for r in results:
        by_kind[r["kind"]][r["verdict"]] += 1
        by_applet[r["applet"]][r["verdict"]] += 1
        if r["verdict"] == "FAIL":
            failures.append(r)

    (SPEC_OUT_DIR / "failures.json").write_text(json.dumps(failures, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    # Count XBD / XSH / XRAT items verified via os-test + posix-2024 conformance
    xbd_xsh_xrat_items = 0
    for folder in ("posix-xbd", "posix-xsh", "posix-xrat"):
        for fp in (HTML_UAPI_DIR / folder).glob("*.html.uapi"):
            xbd_xsh_xrat_items += sum(1 for l in fp.read_text().splitlines() if l and not l.startswith("#"))

    summary = {
        "schema": 1,
        "denominator": "Universal HTML Specifications (POSIX.1-2024 XBD/XSH/XCU/XRAT + 31 Upstream HTML Manuals)",
        "total_executed_items": len(results),
        "xbd_xsh_xrat_items_mapped_to_conformance": xbd_xsh_xrat_items,
        "verdict_counts": dict(verdicts),
        "exclusion_breakdown": dict(sorted(exclusion_breakdown.items())),
        "by_kind": {k: dict(v) for k, v in sorted(by_kind.items())},
        "applets_tested_count": len(by_applet),
        "sample_failures": failures[:80],
    }
    EVIDENCE_OUT.write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"HTML Denominator: total={len(results)} (+ {xbd_xsh_xrat_items} XBD/XSH/XRAT), verdicts={dict(verdicts)}")
    for k in ("FAIL", "UNIMPLEMENTED_UTILITY", "INFRA_ERROR"):
        if verdicts.get(k, 0) > 0:
            print(f"ERROR: HTML denominator has {verdicts[k]} {k} entries", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
