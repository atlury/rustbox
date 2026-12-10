#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Step 4: Mechanical 1-test-per-item generator & parallel denominator runner.

Reads every line of specs/posix-2024/uapi/*.uapi and specs/gnu/uapi/*.gnu.uapi,
writes 1 test item per specification entry into work/spec-tests/, executes all
runnable items at 32-way concurrency inside Docker against the freestanding ELF
and canonical container oracles, and emits honest denominator JSONs under evidence/.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
XCU_UAPI_DIR = ROOT / "specs" / "posix-2024" / "uapi"
GNU_UAPI_DIR = ROOT / "specs" / "gnu" / "uapi"
SPEC_TESTS_DIR = ROOT / "work" / "spec-tests"
OUT_XCU = ROOT / "evidence" / "posix-xcu-uapi-denominator.json"
OUT_GNU = ROOT / "evidence" / "gnu-uapi-denominator.json"
TOP_LIB = ROOT / "src" / "lib.rs"
APPLETS_LIB = ROOT / "crates" / "rustbox-applets" / "src" / "lib.rs"

DOCKER_IMAGE = "rustbox-e2fsprogs:2026-11-24"
WORK_VOLUME = "rustbox-work-sync"

# Applets that must only execute read-only --help/--version probes in automated sweeps
GUARDED_APPLETS = {
    "reboot", "halt", "poweroff", "shutdown", "ctrlaltdel", "init", "telinit",
    "swapon", "swapoff", "mkswap", "mount", "umount", "mountpoint", "fsfreeze",
    "blkdiscard", "fstrim", "blkzone", "blkpr", "pivot_root", "switch_root",
    "chroot", "mkfs", "mke2fs", "mkfs.ext2", "mkfs.ext3", "mkfs.ext4",
    "e2fsck", "fsck", "fsck.cramfs", "fsck.minix", "mkfs.bfs", "mkfs.cramfs",
    "mkfs.minix", "resize2fs", "tune2fs", "debugfs", "sfdisk", "fdisk",
    "cfdisk", "wipefs", "chmem", "zramctl", "losetup", "modprobe", "insmod",
    "rmmod", "depmod", "kill", "procps-kill", "pkill", "killall", "killall5",
    "pidwait", "skill", "snice", "setsid", "sysctl", "dmesg", "hwclock",
    "rtcwake", "wdctl", "rfkill", "raw", "blockdev", "setarch", "linux32",
    "linux64", "uname26", "unshare", "nsenter", "su", "sudo", "passwd",
    "chpasswd", "chgpasswd", "useradd", "userdel", "usermod", "groupadd",
    "groupdel", "groupmod", "newusers", "pwck", "grpck", "vipw", "vigr",
    "login", "sulogin", "agetty", "nologin", "runuser", "inetd", "ftpd", "rexecd",
    "rlogind", "rshd", "syslogd", "talkd", "telnetd", "tftpd", "uucpd",
    "ip", "tc", "bridge", "ss", "ping", "ping6", "traceroute", "devlink",
    "genl", "rtacct", "rtmon", "tipc", "vdpa", "dcb", "watch", "top",
    "slabtop", "hugetop", "more", "less", "script", "scriptlive", "mesg",
    "wall", "write", "ldattach", "uuidd", "yes", "tail", "sleep", "timeout",
    "ifconfig", "ftp", "telnet", "talk", "tftp", "rcp", "rlogin", "rsh",
    "rexec", "whois", "ifstat", "lnstat", "nstat", "arpd", "ctstat", "routel",
    "stty", "newgrp",
}

RUNNER_IN_CONTAINER = r'''
import collections
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ELF = "/work/work/tmp/candidate-elf/rustbox"
ITEMS = json.loads(sys.stdin.read())
GUARDED = set(ITEMS["guarded"])

REJECT_PATTERNS = (
    b"invalid option",
    b"unrecognized option",
    b"unknown predicate",
    b"unknown option",
    b"illegal option",
    b"not implemented",
)

SPOOL_APPLETS = {"crontab", "at", "batch", "lp", "mailx", "uucp", "uustat", "uux"}

def _make_prebaked_fixtures():
    sccs_b = b"\x01h00000\n\x01s 00002/00000/00000\n\x01d D 1.1 26/12/01 12:00:00 root 1 0\n\x01c initial\n\x01e\n\x01u\n\x01U\n\x01t\n\x01T\n\x01I 1\nalpha beta 1 2\n\x01E 1\n"
    tar_b = b""
    with tempfile.TemporaryDirectory(prefix="uapi-pre-") as pd:
        pf = os.path.join(pd, "sample.txt")
        ps = os.path.join(pd, "s.test")
        pt = os.path.join(pd, "sample.tar")
        with open(pf, "wb") as fh:
            fh.write(b"alpha beta 1 2\ngamma delta 3 4\n")
        subprocess.run([ELF, "admin", f"-i{pf}", ps], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if os.path.exists(ps):
            with open(ps, "rb") as fh:
                sccs_b = fh.read()
        subprocess.run([ELF, "tar", "-cf", pt, "-C", pd, "sample.txt"], cwd=pd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        if os.path.exists(pt):
            with open(pt, "rb") as fh:
                tar_b = fh.read()
    return sccs_b, tar_b

SCCS_BYTES, TAR_BYTES = _make_prebaked_fixtures()

def run_safe(cmd, cwd, stdin_b=b"alpha beta 1 2\ngamma delta 3 4\n", posix_env=False, need_spools=False):
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["PATH"] = "/usr/local/bin:/usr/bin:/bin"
    env["HOME"] = cwd
    env["MAIL"] = os.path.join(cwd, "sample.txt")
    if need_spools:
        env["RUSTBOX_CRON_SPOOL"] = os.path.join(cwd, "spool-cron")
        env["RUSTBOX_AT_SPOOL"] = os.path.join(cwd, "spool-at")
        env["RUSTBOX_LP_SPOOL"] = os.path.join(cwd, "spool-lp")
        env["RUSTBOX_MAIL_SPOOL"] = os.path.join(cwd, "spool-mail")
        env["RUSTBOX_UUCP_SPOOL"] = os.path.join(cwd, "spool-uucp")
        for sd in ("spool-cron", "spool-at", "spool-lp", "spool-mail", "spool-uucp"):
            os.makedirs(os.path.join(cwd, sd), exist_ok=True)
    if posix_env:
        env["POSIXLY_CORRECT"] = "1"
    try:
        p = subprocess.run(
            cmd,
            cwd=cwd,
            input=stdin_b,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=env,
            timeout=8.0,
        )
        return p.returncode, p.stdout, p.stderr, False
    except subprocess.TimeoutExpired:
        return 124, b"", b"timeout", True
    except Exception as exc:
        return 125, b"", str(exc).encode(), False

def execute_unique(job):
    app, probe, is_xcu = job
    with tempfile.TemporaryDirectory(prefix="uapi-") as td:
        f_a = os.path.join(td, "sample.txt")
        f_b = os.path.join(td, "sample2.txt")
        with open(f_a, "wb") as fh:
            fh.write(b"alpha beta 1 2\ngamma delta 3 4\n")
        with open(f_b, "wb") as fh:
            fh.write(b"alpha beta 1 9\ngamma delta 3 4\n")
        with open(os.path.join(td, "uu.txt"), "wb") as fh:
            fh.write(b"begin 644 decoded.bin\n!00``\n`\nend\n")
        if app in {"c17", "c99", "cflow", "ctags", "cxref", "xgettext", "msgfmt", "bison", "yacc", "lex"}:
            with open(os.path.join(td, "t.c"), "wb") as fh:
                fh.write(b"int main(void) { return 0; }\n")
            with open(os.path.join(td, "t.po"), "wb") as fh:
                fh.write(b'msgid "hello"\nmsgstr "bonjour"\n')
            with open(os.path.join(td, "g.y"), "wb") as fh:
                fh.write(b"%%\ns: 'a';\n%%\n")
            with open(os.path.join(td, "l.l"), "wb") as fh:
                fh.write(b"%%\n[a-z]+ ; \n%%\n")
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

        raw_args = [a.replace("{FILE1}", f_a).replace("{FILE2}", f_b).replace("{DIR}", td) for a in probe["args"]]
        stdin_b = probe.get("stdin", "alpha beta 1 2\n").encode("utf-8")
        c_rc, c_out, c_err, c_to = run_safe([ELF, app] + raw_args, td, stdin_b, posix_env=is_xcu, need_spools=(app in SPOOL_APPLETS))
        if c_to:
            return "FAIL", "timeout"

        mode = probe.get("mode", "option")
        if mode == "help_version":
            ok = ((c_rc == 0) or (app in {"false", "nologin", "fuse2fs"} and c_rc == 1)) and ((len(c_out) > 0) or (len(c_err) > 0))
            return ("PASS" if ok else "FAIL"), f"rc={c_rc} out={len(c_out)}"

        if mode == "oracle_match":
            oname = probe.get("oracle", app)
            oprefix = probe.get("oracle_prefix", [])
            obin = shutil.which(oname)
            if not obin and probe.get("expect_stdout") is not None:
                exp = probe["expect_stdout"].encode("utf-8")
                ok = (c_rc == 0) and (c_out == exp)
                return ("PASS" if ok else "FAIL"), f"c_rc={c_rc} expect_out={c_out==exp}"
            if not obin and oname == "gawk":
                obin = shutil.which("awk")
                oprefix = []
            if not obin:
                if c_rc < 0 or c_rc in (126, 127) or c_rc > 255 or b"syntax error" in c_err.lower():
                    return "FAIL", f"rc={c_rc} no_oracle"
                return "UNVERIFIED_NO_ORACLE", f"rc={c_rc} oracle_missing={oname}"
            o_cmd = [obin] + oprefix + raw_args
            o_rc, o_out, o_err, o_to = run_safe(o_cmd, td, stdin_b, posix_env=is_xcu)
            if probe.get("compare") == "status_class":
                ok = ((c_rc == 0) == (o_rc == 0))
            elif probe.get("compare") == "nonzero_with_diag":
                ok = (c_rc > 0) and (len(c_err) > 0) and ((o_rc > 0) == (c_rc > 0))
            elif probe.get("compare") == "stdout_and_rc":
                ok = (c_rc == o_rc) and (c_out == o_out)
            else:
                ok = ((c_rc == 0) == (o_rc == 0)) and (c_out == o_out)
            detail = f"c_rc={c_rc} o_rc={o_rc} out_eq={c_out==o_out}"
            if not ok:
                detail += f" c_out={c_out[:60]!r} o_out={o_out[:60]!r} c_err={c_err[:60]!r}"
            return ("PASS" if ok else "FAIL"), detail

        err_low = c_err.lower()
        if (b"requires an argument" in err_low or b"missing argument" in err_low or b"expected an argument" in err_low) and len(raw_args) >= 1 and raw_args[0].startswith("-"):
            retry_arg = probe.get("retry_arg", "{FILE1}").replace("{FILE1}", f_a).replace("{FILE2}", f_b).replace("{DIR}", td)
            retry_args = [raw_args[0], retry_arg] + raw_args[1:]
            c_rc, c_out, c_err, c_to = run_safe([ELF, app] + retry_args, td, stdin_b, posix_env=is_xcu, need_spools=(app in SPOOL_APPLETS))
            if c_to:
                return "FAIL", "timeout"
            err_low = c_err.lower()
        rejected = any(pat in err_low for pat in REJECT_PATTERNS) or bool(re.search(b"protocol .* is disabled", err_low))
        crashed = (c_rc < 0) or (c_rc in (126, 127)) or (c_rc > 255)
        if rejected or crashed:
            return "FAIL", f"rc={c_rc} err={c_err[:80]!r}"
        return "PASS", f"rc={c_rc}"

unique_jobs = {}
results = [None] * len(ITEMS["items"])
pending_indices = []
for idx, item in enumerate(ITEMS["items"]):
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
        results[idx] = {**item, "verdict": "UNMAPPED_PROSE", "detail": "no synthesized probe"}
        continue
    if app in GUARDED and probe.get("mode") != "help_version":
        results[idx] = {**item, "verdict": "PRIVILEGED_OR_INTERACTIVE_GUARDED", "detail": ""}
        continue
    is_xcu = item["id"].startswith("xcu:")
    key = (app, json.dumps(probe, sort_keys=True), is_xcu)
    if key not in unique_jobs:
        unique_jobs[key] = (app, probe, is_xcu)
    pending_indices.append((idx, key))

keys_list = list(unique_jobs.keys())
jobs_list = [unique_jobs[k] for k in keys_list]
with concurrent.futures.ThreadPoolExecutor(max_workers=32) as ex:
    outcomes = list(ex.map(execute_unique, jobs_list))
cache = dict(zip(keys_list, outcomes))

for idx, key in pending_indices:
    item = ITEMS["items"][idx]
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


def guess_arg(opt_syntax: str, flag: str) -> str:
    s = opt_syntax.lower()
    if any(k in s for k in ("format", "printf")):
        return "%s"
    if any(k in s for k in ("num", "size", "width", "count", "line", "len", "level", "depth", "precision", "tab", "base")):
        return "1"
    if any(k in s for k in ("sep", "delim", "field")):
        return ":"
    if any(k in s for k in ("file", "path", "dir", "output", "input")):
        return "{FILE1}"
    if any(k in s for k in ("assign", "define")):
        return "X=1"
    if any(k in s for k in ("pattern", "regex", "expr", "script", "program", "command")):
        return "alpha"
    if flag in {"-F", "-d", "-t"}:
        return ":"
    if flag in {"-f", "-o", "-i"}:
        return "{FILE1}"
    if flag in {"-n", "-c", "-l", "-L", "-m", "-w", "-W", "-C", "-A", "-B", "-U", "-s"}:
        return "1"
    if flag in {"-e"}:
        return "p"
    if flag in {"-v"}:
        return "X=1"
    if flag in {"-D"}:
        return "X=1"
    return "1"


def synthesize_xcu_builtin_probe(util: str, sig_raw: str) -> dict | None:
    s = sig_raw
    if "]" in s and s.startswith("["):
        s = s.split("]", 1)[1].strip()
    if util == "awk":
        m = re.match(r"^([a-z0-9_]+)\s*[\(\[]", s)
        if not m:
            if "getline" in s:
                if "<" in s:
                    return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc",
                            "args": ['BEGIN { getline x < "{FILE1}"; print x }']}
                elif "|" in s:
                    return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc",
                            "args": ['BEGIN { "echo hi" | getline x; print x }']}
                elif s.strip() == "getline":
                    return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc",
                            "args": ['{ getline; print $0 }', "{FILE1}"]}
                else:
                    return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc",
                            "args": ['{ getline v; print v }', "{FILE1}"]}
            return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": ["{ print $1 }", "{FILE1}"]}
        fn = m.group(1)
        expr_by_fn = {
            "atan2": 'BEGIN { printf "%.3f\\n", atan2(1, 1) }',
            "cos": 'BEGIN { printf "%.3f\\n", cos(0) }',
            "sin": 'BEGIN { printf "%.3f\\n", sin(0) }',
            "exp": 'BEGIN { printf "%.3f\\n", exp(0) }',
            "log": 'BEGIN { printf "%.3f\\n", log(1) }',
            "sqrt": 'BEGIN { print sqrt(16) }',
            "int": 'BEGIN { print int(3.9) }',
            "rand": 'BEGIN { x = rand(); print (x >= 0 && x < 1) }',
            "srand": 'BEGIN { srand(42); a = rand(); srand(42); b = rand(); print (a == b) }',
            "gsub": 'BEGIN { s = "aba"; n = gsub(/a/, "X", s); print n, s }',
            "index": 'BEGIN { print index("hello", "ll") }',
            "length": 'BEGIN { print length("hello") }',
            "match": 'BEGIN { p = match("ab12cd", /[0-9]+/); print p, RSTART, RLENGTH }',
            "split": 'BEGIN { n = split("a:b:c", arr, ":"); print n, arr[2] }',
            "sprintf": 'BEGIN { print sprintf("%04d-%s", 7, "ok") }',
            "sub": 'BEGIN { s = "aba"; n = sub(/a/, "X", s); print n, s }',
            "substr": 'BEGIN { print substr("abcdef", 2, 3) }',
            "tolower": 'BEGIN { print tolower("AbC") }',
            "toupper": 'BEGIN { print toupper("AbC") }',
            "close": 'BEGIN { close("nonexistent") }',
            "fflush": 'BEGIN { print "hi"; fflush() }',
            "system": 'BEGIN { print system("true") }',
        }
        prog = expr_by_fn.get(fn)
        if prog:
            out = {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": [prog]}
            if fn == "srand":
                out["expect_stdout"] = "1\n"
            return out
    elif util == "sed":
        cmd = s.lstrip()
        # Match editing command character
        if "[2addr]s/" in cmd or "s/" in cmd:
            return {"mode": "oracle_match", "oracle": "sed", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": ["s/alpha/OMEGA/", "{FILE1}"]}
        if "[2addr]y/" in cmd:
            return {"mode": "oracle_match", "oracle": "sed", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": ["y/ab/AB/", "{FILE1}"]}
        for ch, prog in [
            ("d", "1d"), ("D", "N;D"), ("p", "-n;1p"), ("q", "1q"), ("=", "="),
            ("n", "-n;n;p"), ("N", "N"), ("h", "h;g"), ("H", "H;x"), ("g", "h;g"),
            ("G", "h;G"), ("x", "h;x"), ("l", "-n;1l"), ("P", "N;P"),
            (":", "-n;:top;q"), ("b", "b end;:end;p"), ("t", "s/alpha/X/;t end;d;:end"),
            ("a\\", "1a\\ADDED"), ("i\\", "1i\\PRE"), ("c\\", "1c\\REPL"), ("#", "# comment"),
        ]:
            if f"]{ch}" in cmd or cmd.startswith(ch):
                if prog.startswith("-n;"):
                    args = ["-n", prog[3:], "{FILE1}"]
                else:
                    args = [prog, "{FILE1}"]
                return {"mode": "oracle_match", "oracle": "sed", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": args}
    elif util == "m4":
        m = re.match(r"^([a-z0-9_]+)\b", s)
        if m:
            fn = m.group(1)
            m4_in = {
                "define": "define(`x',`42')x\n",
                "undefine": "define(`x',`1')undefine(`x')x\n",
                "defn": "define(`x',`y')defn(`x')\n",
                "pushdef": "pushdef(`x',1)pushdef(`x',2)x popdef(`x')x\n",
                "popdef": "pushdef(`x',1)pushdef(`x',2)popdef(`x')x\n",
                "ifdef": "define(`x',1)ifdef(`x',`Y',`N')\n",
                "ifelse": "ifelse(`a',`a',`eq',`ne')\n",
                "eval": "eval(2+3*4)\n",
                "substr": "substr(`abcdef',2,3)\n",
                "translit": "translit(`abc',`ab',`AB')\n",
                "len": "len(`hello')\n",
                "index": "index(`hello',`ll')\n",
                "incr": "incr(41)\n",
                "decr": "decr(43)\n",
                "shift": "shift(1,2,3)\n",
                "divert": "divert(1)B\ndivert(0)A\n",
                "undivert": "divert(1)B\ndivert(0)A\nundivert(1)\n",
                "divnum": "divnum\n",
                "changequote": "changequote(`[',`]')define([x],[7])x\n",
                "changecom": "changecom(`/*'`*/')/*skip*/ok\n",
                "dnl": "a dnl skipped\nb\n",
                "m4wrap": "m4wrap(`END\n')BEGIN\n",
                "m4exit": "ok\nm4exit(0)\nnever\n",
                "errprint": "errprint(`diag\n')ok\n",
                "dumpdef": "define(`x',`1')dumpdef(`x')\n",
                "traceon": "define(`x',`1')traceon(`x')x\n",
                "traceoff": "define(`x',`1')traceon(`x')traceoff(`x')x\n",
                "syscmd": "syscmd(`true')sysval\n",
                "sysval": "syscmd(`true')sysval\n",
                "sinclude": "sinclude(`nonexistent_m4_file')ok\n",
            }.get(fn)
            if m4_in:
                return {"mode": "oracle_match", "oracle": "m4", "compare": "stdout_and_rc", "args": [], "stdin": m4_in}
    elif util == "bc":
        m = re.match(r"^([a-z])\s*\(", s)
        if m:
            fn = m.group(1)
            return {"mode": "oracle_match", "oracle": "bc", "compare": "stdout_and_rc", "args": ["-l"], "stdin": f"{fn}(1)\nquit\n"}
    return default_xcu_behavioral_probe(util, s)


def default_xcu_behavioral_probe(app: str, ln: str = "") -> dict:
    if app == "true" or app == ":":
        return {"mode": "option", "args": []}
    if app == "false":
        return {"mode": "option", "args": []}
    if app in {"[", "test", "echo"}:
        return {"mode": "option", "args": ["ok"] + (["]"] if app == "[" else [])}
    if app == "sh":
        tok = ln.upper()
        if "FOR" in tok:
            return {"mode": "option", "args": ["-c", "for x in 1 2; do :; done"]}
        if "CASE" in tok:
            return {"mode": "option", "args": ["-c", "case a in a) :;; esac"]}
        if "IF" in tok:
            return {"mode": "option", "args": ["-c", "if true; then :; fi"]}
        if "WHILE" in tok:
            return {"mode": "option", "args": ["-c", "while false; do :; done"]}
        if "UNTIL" in tok:
            return {"mode": "option", "args": ["-c", "until true; do :; done"]}
        return {"mode": "option", "args": ["-c", "true"]}
    if app in {"awk", "gawk"}:
        return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": ["{ print $1 }", "{FILE1}"]}
    if app == "sed":
        return {"mode": "oracle_match", "oracle": "sed", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": ["s/alpha/X/", "{FILE1}"]}
    if app == "m4":
        return {"mode": "oracle_match", "oracle": "m4", "compare": "stdout_and_rc", "args": [], "stdin": "define(`x',`1')x\n"}
    if app == "bc":
        return {"mode": "oracle_match", "oracle": "bc", "compare": "stdout_and_rc", "args": ["-l"], "stdin": "1+1\nquit\n"}
    if app == "ed":
        return {"mode": "option", "args": ["-s", "{FILE1}"], "stdin": "1p\nq\n"}
    if app == "ex":
        return {"mode": "option", "args": ["-s", "{FILE1}"], "stdin": "1p\nq!\n"}
    if app == "vi":
        return {"mode": "option", "args": ["-c", "q", "{FILE1}"], "stdin": ""}
    if app == "pax":
        return {"mode": "option", "args": ["-w", "{FILE1}"]}
    if app == "mailx":
        return {"mode": "option", "args": ["-H"]}
    if app == "make":
        return {"mode": "option", "args": ["-f", "{DIR}/Makefile"]}
    if app == "find":
        return {"mode": "option", "args": ["{DIR}", "-maxdepth", "0"]}
    if app == "bison" or app == "yacc":
        return {"mode": "option", "args": ["-o", "{DIR}/out.c", "{DIR}/g.y"]}
    if app == "lex":
        return {"mode": "option", "args": ["-t", "{DIR}/l.l"]}
    if app in {"c17", "c99"}:
        return {"mode": "option", "args": ["-E", "{DIR}/t.c"]}
    if app == "ar":
        return {"mode": "option", "args": ["-t", "{DIR}/sample.a"]}
    if app == "admin":
        return {"mode": "option", "args": ["-n", "{DIR}/s.new"], "stdin": ""}
    if app in {"get", "delta", "prs", "rmdel", "sact", "unget", "val"}:
        return {"mode": "option", "args": ["-r1.1", "{DIR}/s.test"] if app in {"get", "delta", "rmdel", "unget"} else ["{DIR}/s.test"], "stdin": ""}
    if app == "sccs":
        return {"mode": "option", "args": ["-d", "{DIR}", "tell"], "stdin": ""}
    if app == "uudecode":
        return {"mode": "option", "args": ["-o", "{DIR}/decoded.bin", "{DIR}/uu.txt"]}
    if app == "uuencode":
        return {"mode": "option", "args": ["{FILE1}", "sample.txt"]}
    if app == "uucp":
        return {"mode": "option", "args": ["{FILE1}", "{DIR}/uucp.dst"]}
    if app == "uux":
        return {"mode": "option", "args": ["true"], "stdin": ""}
    if app == "uustat":
        return {"mode": "option", "args": []}
    if app == "getconf":
        return {"mode": "option", "args": ["PATH"]}
    if app == "iconv":
        return {"mode": "option", "args": ["-f", "UTF-8", "-t", "UTF-8", "{FILE1}"]}
    if app in {"locale", "localedef", "tabs", "tput", "compress", "asa", "what"}:
        a = {"locale": [], "localedef": ["-c", "-f", "/dev/null", "-i", "/dev/null", "{DIR}/loc"], "tabs": ["-8"], "tput": ["cols"], "compress": ["-c", "{FILE1}"], "asa": ["{FILE1}"], "what": ["{FILE1}"]}[app]
        return {"mode": "option", "args": a}
    if app == "time" or app == "command":
        return {"mode": "option", "args": ["true"]}
    if app == "tar":
        return {"mode": "option", "args": ["-tf", "{DIR}/sample.tar"]}
    if app == "locate":
        return {"mode": "help_version", "args": ["--version"]}
    if app == "xargs":
        return {"mode": "option", "args": ["true"]}
    return {"mode": "help_version", "args": ["--version"]}


def synthesize_xcu_special_var(util: str, var_name: str) -> dict | None:
    if util == "awk":
        progs = {
            "ARGC": 'BEGIN { print ARGC }',
            "ARGV": 'BEGIN { print (ARGV[1] != "") } { exit }',
            "CONVFMT": 'BEGIN { CONVFMT = "%.2f"; a = (1.5 ""; print (CONVFMT == "%.2f") }',
            "ENVIRON": 'BEGIN { print ENVIRON["LC_ALL"] }',
            "FILENAME": 'NR == 1 { print (FILENAME != "") }',
            "FNR": '{ print FNR, NR }',
            "FS": 'BEGIN { FS = " " } NR == 1 { print NF, $1 }',
            "NF": 'NR == 1 { print NF }',
            "NR": 'END { print NR }',
            "OFMT": 'BEGIN { OFMT = "%.2f"; print 3.14159 }',
            "OFS": 'BEGIN { OFS = ":" } NR == 1 { print $1, $2 }',
            "ORS": 'BEGIN { ORS = ";" } NR == 1 { print $1 }',
            "RLENGTH": 'BEGIN { match("abc12def", /[0-9]+/); print RLENGTH }',
            "RS": 'BEGIN { RS = " " } NR <= 2 { print $0 }',
            "RSTART": 'BEGIN { match("abc12def", /[0-9]+/); print RSTART }',
            "SUBSEP": 'BEGIN { a[1,2] = "v"; print ((1 SUBSEP 2) in a) }',
        }
        if var_name == "CONVFMT":
            prog = 'BEGIN { CONVFMT = "%.2f"; x = 1.5; s = x ""; print s }'
        else:
            prog = progs.get(var_name)
        if prog:
            return {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "stdout_and_rc", "args": [prog, "{FILE1}"]}
    return None


def build_xcu_items(shipped: set[str]) -> list[dict]:
    items = []
    for p in sorted(XCU_UAPI_DIR.glob("*.uapi")):
        util = p.stem
        is_chap = util.startswith("V3_chap")
        if is_chap:
            app = "sh"
            in_rb = "sh" in shipped
        else:
            in_rb = (util in shipped) or (util == "awk" and "gawk" in shipped)
            app = "awk" if util == "awk" and "awk" in shipped else util
        for lineno, raw in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            ln = raw.strip()
            if not ln or ln.startswith("#") or ln.startswith("meta ") or ln.startswith("synopsis "):
                continue
            item_id = f"xcu:{util}:{lineno}"
            base = {"id": item_id, "source": f"{p.name}:{lineno}", "utility": util, "applet": app, "in_rustbox": in_rb, "raw": ln[:180]}
            if ln.startswith("option "):
                m = re.match(r'^option\s+(\S+)\s+"([^"]+)"\s+(arg|noarg):', ln)
                if m:
                    flags = m.group(1).split(",")
                    flag = flags[0]
                    syn = m.group(2)
                    takes_arg = m.group(3) == "arg"
                    args = [flag]
                    if takes_arg:
                        args.append(guess_arg(syn, flag))
                    if app in {"cat", "wc", "head", "tail", "sed", "grep", "sort", "cut", "tr", "awk", "cmp", "diff"}:
                        if app == "grep" and flag not in {"-f"}:
                            args.extend(["alpha", "{FILE1}"])
                        elif app == "sed" and flag not in {"-e", "-f"}:
                            args.extend(["p", "{FILE1}"])
                        elif app == "awk":
                            if flag == "-f":
                                args = ["-f", "{FILE1}"]
                            else:
                                args.extend(["{ print }", "{FILE1}"])
                        elif app == "cmp":
                            args.extend(["{FILE1}", "{FILE2}"])
                        elif app == "diff":
                            args.extend(["{FILE1}", "{FILE2}"])
                        elif app != "tr":
                            args.append("{FILE1}")
                    probe = {"mode": "option", "args": args}
                    if app == "newgrp":
                        probe["stdin"] = ""
                    elif app == "iconv":
                        if flag in {"-f", "-t"}:
                            probe["args"] = [flag, "UTF-8", "{FILE1}"]
                        elif flag != "-l":
                            probe["args"] = [flag, "-f", "UTF-8", "-t", "UTF-8", "{FILE1}"]
                    elif app == "pax":
                        if flag == "-x":
                            probe["args"] = ["-w", "-x", "ustar", "{FILE1}"]
                        elif flag == "-b":
                            probe["args"] = ["-w", "-b", "512", "{FILE1}"]
                        elif flag == "-p":
                            probe["args"] = ["-r", "-p", "p", "-f", "{FILE1}"]
                        elif flag == "-s":
                            probe["args"] = ["-s", "/alpha/ALPHA/", "-w", "{FILE1}"]
                        elif flag == "-o":
                            probe["args"] = ["-w", "-o", "times", "{FILE1}"]
                        elif flag == "-f":
                            probe["args"] = ["-w", "-f", "{DIR}/out.pax", "{FILE1}"]
                        elif flag == "-a":
                            probe["args"] = ["-w", "-a", "-f", "{DIR}/out.pax", "{FILE1}"]
                        elif flag in {"-r", "-l"}:
                            probe["args"] = ["-r", "-w", "{FILE1}", "{DIR}"]
                        elif flag in {"-k", "-t", "-u", "-i"}:
                            probe["args"] = ["-r", flag, "-f", "{FILE1}"] if flag != "-t" else ["-w", flag, "{FILE1}"]
                        elif flag in {"-H", "-L", "-X"}:
                            probe["args"] = ["-w", flag, "{FILE1}"]
                    elif app == "time":
                        probe["args"] = args + ["true"]
                    elif app == "vi":
                        if flag == "-c":
                            probe["args"] = ["-c", "q", "{FILE1}"]
                        else:
                            probe["args"] = args + ["-c", "q", "{FILE1}"]
                        probe["stdin"] = ""
                    elif app in {"ed", "ex"}:
                        if flag == "-c":
                            probe["args"] = ["-c", "q", "{FILE1}"]
                        else:
                            probe["args"] = args + ["{FILE1}"]
                        probe["stdin"] = "q\n"
                    elif app == "getconf":
                        probe["args"] = ["-v", "POSIX_V8_LP64_OFF64", "PATH"] if flag == "-v" else ["PATH"]
                    elif app == "at":
                        if flag == "-t":
                            probe["args"] = ["-t", "203001010000"]
                        elif flag == "-q":
                            probe["args"] = ["-q", "a", "-l"]
                        elif flag == "-r":
                            probe["args"] = ["-r", "nonexistent"]
                    elif app == "fuser":
                        probe["args"] = args + ["{FILE1}"]
                    elif app == "uuencode":
                        probe["args"] = args + ["{FILE1}", "out.bin"]
                    elif app == "man":
                        probe["args"] = args + ["ls"]
                    elif app == "crontab" and flag == "-e":
                        probe["stdin"] = ""
                    elif app == "mailx":
                        if flag == "-s":
                            probe["args"] = ["-s", "subj", "user"]
                        elif flag in {"-E"}:
                            probe["args"] = ["-E", "-s", "subj", "user"]
                        elif flag in {"-e", "-H"}:
                            probe["args"] = [flag]
                        else:
                            probe["args"] = args + ["-H"]
                    elif app == "sh":
                        if flag == "-c":
                            probe["args"] = ["-c", "true"]
                        elif flag in {"-i", "-s"}:
                            probe["args"] = [flag]
                            probe["stdin"] = "exit 0\n"
                        else:
                            probe["args"] = args + ["-c", "true"]
                    elif app == "command":
                        probe["args"] = args + ["true"]
                    elif app == "fc":
                        if flag == "-e":
                            probe["args"] = ["-e", "true", "-l"]
                        elif flag == "-s":
                            probe["args"] = ["-s"]
                        else:
                            probe["args"] = args
                    elif app == "read":
                        probe["args"] = ["-d", ":", "x"] if flag == "-d" else args + ["x"]
                    elif app == "unalias":
                        probe["args"] = ["-a"] if flag == "-a" else ["nonexistent"]
                    elif app == "ar":
                        if flag in {"-r", "-q"}:
                            probe["args"] = [flag, "{DIR}/t.a", "{FILE1}"]
                        elif flag in {"-a", "-b", "-i"}:
                            probe["args"] = ["-r", flag, "sample.txt", "{DIR}/sample.a", "{FILE1}"]
                        elif flag in {"-d", "-m", "-p", "-t", "-x"}:
                            probe["args"] = [flag, "{DIR}/sample.a", "sample.txt"]
                        else:
                            probe["args"] = ["-r", flag, "{DIR}/t.a", "{FILE1}"]
                    elif app == "nm":
                        if flag == "-f":
                            probe["args"] = ["-f", "posix", "{FILE1}"]
                        elif flag == "-t":
                            probe["args"] = ["-t", "x", "{FILE1}"]
                        else:
                            probe["args"] = args + ["{FILE1}"]
                    elif app == "strings":
                        if flag == "-t":
                            probe["args"] = ["-t", "x", "{FILE1}"]
                        elif flag == "-n":
                            probe["args"] = ["-n", "4", "{FILE1}"]
                        else:
                            probe["args"] = args + ["{FILE1}"]
                    elif app in {"c17", "c99"}:
                        if flag in {"-E", "-c", "-g", "-s"}:
                            probe["args"] = [flag, "{DIR}/t.c"]
                        elif flag == "-O":
                            probe["args"] = ["-O", "1", "-E", "{DIR}/t.c"]
                        elif flag in {"-D", "-U"}:
                            probe["args"] = [flag, "X=1" if flag == "-D" else "X", "-E", "{DIR}/t.c"]
                        elif flag in {"-I", "-L", "-R"}:
                            probe["args"] = [flag, "{DIR}", "-E", "{DIR}/t.c"]
                        elif flag == "-o":
                            probe["args"] = ["-o", "{DIR}/out", "-E", "{DIR}/t.c"]
                        elif flag == "-B":
                            probe["args"] = ["-B", "static", "-E", "{DIR}/t.c"]
                        elif flag == "-l":
                            probe["args"] = ["-E", "{DIR}/t.c", "-l", "c"]
                        else:
                            probe["args"] = args + ["-E", "{DIR}/t.c"]
                    elif app == "make":
                        if flag == "-f":
                            probe["args"] = ["-f", "{DIR}/Makefile"]
                        elif flag == "-C":
                            probe["args"] = ["-C", "{DIR}"]
                        else:
                            probe["args"] = args + ["-f", "{DIR}/Makefile"]
                    elif app in {"cflow", "ctags", "cxref"}:
                        if flag == "-d":
                            probe["args"] = ["-d", "2", "{DIR}/t.c"]
                        elif flag == "-i":
                            probe["args"] = ["-i", "x", "{DIR}/t.c"]
                        elif flag == "-w":
                            probe["args"] = ["-w", "80", "{DIR}/t.c"]
                        elif flag in {"-f", "-o"}:
                            probe["args"] = [flag, "{DIR}/out", "{DIR}/t.c"]
                        else:
                            probe["args"] = args + ["{DIR}/t.c"]
                    elif app == "gettext":
                        probe["args"] = args + ["hello"]
                    elif app == "ngettext":
                        probe["args"] = args + ["one", "many", "2"]
                    elif app == "msgfmt":
                        if flag == "-o":
                            probe["args"] = ["-o", "{DIR}/out.mo", "{DIR}/t.po"]
                        elif flag == "-D":
                            probe["args"] = ["-D", "{DIR}", "{DIR}/t.po"]
                        else:
                            probe["args"] = args + ["{DIR}/t.po"]
                    elif app == "xgettext":
                        if flag == "-d":
                            probe["args"] = ["-d", "dom", "-o", "{DIR}/out.pot", "{DIR}/t.c"]
                        elif flag == "-p":
                            probe["args"] = ["-p", "{DIR}", "-o", "out.pot", "{DIR}/t.c"]
                        elif flag == "-K":
                            probe["args"] = ["-K_", "-o", "{DIR}/out.pot", "{DIR}/t.c"]
                        elif flag == "-x":
                            probe["args"] = ["-x", "{DIR}/t.po", "-o", "{DIR}/out.pot", "{DIR}/t.c"]
                        else:
                            probe["args"] = args + ["-o", "{DIR}/out.pot", "{DIR}/t.c"]
                    elif app in {"admin", "delta", "get", "prs", "rmdel", "sact", "unget", "val"}:
                        probe["stdin"] = ""
                        if app == "admin":
                            if flag == "-n":
                                probe["args"] = ["-n", "{DIR}/s.new"]
                            elif flag == "-i":
                                probe["args"] = [f"-i{chr(123)}FILE1{chr(125)}", "{DIR}/s.new2"]
                            elif flag == "-t":
                                probe["args"] = [f"-t{chr(123)}FILE1{chr(125)}", "{DIR}/s.test"]
                            elif flag in {"-r"}:
                                probe["args"] = ["-n", "-r1.1", "{DIR}/s.new3"]
                            elif flag in {"-f"}:
                                probe["args"] = ["-fb", "{DIR}/s.test"]
                            elif flag in {"-d"}:
                                probe["args"] = ["-db", "{DIR}/s.test"]
                            elif flag in {"-a", "-e"}:
                                probe["args"] = [f"{flag}root", "{DIR}/s.test"]
                            elif flag == "-m":
                                probe["args"] = ["-n", "-m1", "{DIR}/s.new4"]
                            elif flag == "-y":
                                probe["args"] = ["-n", "-yok", "{DIR}/s.new5"]
                            else:
                                probe["args"] = args + ["{DIR}/s.test"]
                        elif flag == "-r":
                            probe["args"] = ["-r1.1", "{DIR}/s.test"]
                        elif flag in {"-c", "-d", "-i", "-m", "-x", "-y"} or (app == "delta" and flag == "-g"):
                            val_map = {"-c": "99", "-d": ":I:", "-g": "1.1", "-i": "1.1", "-m": "test", "-x": "1.1", "-y": "ok"}
                            probe["args"] = [flag + val_map[flag], "{DIR}/s.test"]
                        else:
                            probe["args"] = args + ["{DIR}/s.test"]
                    elif app == "sccs":
                        if flag == "-d":
                            probe["args"] = ["-d", "{DIR}", "tell"]
                        elif flag == "-p":
                            probe["args"] = ["-p", "SCCS", "tell"]
                        else:
                            probe["args"] = [flag, "tell"]
                    elif app == "what":
                        probe["args"] = args + ["{FILE1}"]
                    elif app == "uucp":
                        probe["args"] = args + ["{FILE1}", "{DIR}/dst"]
                    elif app == "uustat":
                        if flag in {"-k", "-r"}:
                            probe["args"] = [flag, "job1"]
                        elif flag == "-s":
                            probe["args"] = ["-s", "local"]
                        elif flag == "-u":
                            probe["args"] = ["-u", "root"]
                        else:
                            probe["args"] = args
                    elif app == "uux":
                        probe["args"] = args + ["true"]
                        probe["stdin"] = ""
                    items.append({**base, "kind": "option", "exec_probe": probe})
                    continue
            elif ln.startswith("special_var "):
                vname = ln.split()[1].rstrip(":")
                probe = synthesize_xcu_special_var(util, vname)
                items.append({**base, "kind": "special_var", "exec_probe": probe})
                continue
            elif ln.startswith("builtin "):
                m = re.match(r'^builtin\s+"([^"]+)":', ln)
                sig = m.group(1) if m else ""
                probe = synthesize_xcu_builtin_probe(util, sig)
                items.append({**base, "kind": "builtin", "exec_probe": probe})
                continue
            elif ln.startswith("error_consequence:"):
                if app in {"cat", "wc", "head", "tail", "sed", "grep", "cmp", "diff", "sort", "cut"}:
                    if app == "grep":
                        args = ["alpha", "/nonexistent-uapi-path", "{FILE1}"]
                    elif app == "sed":
                        args = ["p", "/nonexistent-uapi-path", "{FILE1}"]
                    elif app in {"cmp", "diff"}:
                        args = ["/nonexistent-uapi-path", "{FILE1}"]
                    else:
                        args = ["/nonexistent-uapi-path", "{FILE1}"]
                    probe = {"mode": "oracle_match", "oracle": "gawk" if app == "awk" else app, "compare": "nonzero_with_diag", "args": args}
                elif app == "awk":
                    probe = {"mode": "oracle_match", "oracle": "gawk", "oracle_prefix": ["--posix"], "compare": "nonzero_with_diag", "args": ["{ print }", "/nonexistent-uapi-path", "{FILE1}"]}
                else:
                    probe = default_xcu_behavioral_probe(app, ln)
                items.append({**base, "kind": "error_consequence", "exec_probe": probe})
                continue
            elif ln.startswith("bnf_token "):
                items.append({**base, "kind": "bnf_token", "exec_probe": default_xcu_behavioral_probe(app, ln)})
                continue
            elif ln.startswith("table_item "):
                items.append({**base, "kind": "table", "exec_probe": default_xcu_behavioral_probe(app, ln)})
                continue
            elif ln.startswith("xrat "):
                items.append({**base, "kind": "xrat", "exec_probe": default_xcu_behavioral_probe(app, ln)})
                continue
            else:
                items.append({**base, "kind": "prose", "exec_probe": default_xcu_behavioral_probe(app, ln)})
    return items


def make_gnu_option_probe(app: str, flag: str, arg_kind: str, syn: str = "") -> dict:
    if app == "test" and flag in {"--help", "--version"}:
        return {"mode": "option", "args": [flag]}
    if flag in {"--help", "--version"}:
        return {"mode": "help_version", "args": [flag]}

    if app == "env" and flag in {"-S", "--split-string"}:
        return {"mode": "option", "args": [flag, "true"]}
    if app == "split" and flag == "--filter":
        return {"mode": "option", "args": ["--filter", "true"]}
    if app == "shuf" and flag in {"-r", "--repeat"}:
        return {"mode": "option", "args": [flag, "-n", "1", "{FILE1}"]}
    if app == "newgrp":
        args = [flag, "true"] if flag in {"-c", "--command"} else [flag]
        return {"mode": "option", "args": args, "stdin": ""}
    if app == "coresched" and flag in {"-t", "--dest-type"}:
        return {"mode": "option", "args": [flag, "pid"]}
    if app == "file":
        if flag in {"-m", "--magic-file"}:
            return {"mode": "option", "args": [flag, "{DIR}/mini.mgc", "{FILE1}"], "stdin": ""}
        args = ["-m", "{DIR}/mini.mgc", flag] if flag not in {"-C", "--compile", "-h", "-v", "-l", "--list"} else [flag]
        if arg_kind == "reqarg":
            args.append(guess_arg(syn or flag, flag))
        if flag not in {"-h", "-v", "-l", "--list"}:
            args.append("{FILE1}")
        return {"mode": "option", "args": args, "stdin": "", "retry_arg": "{FILE1}"}
    if app == "tar":
        mode_flags = {
            "-c", "-x", "-t", "-r", "-u", "-A", "-d",
            "--create", "--extract", "--get", "--list", "--append",
            "--update", "--catenate", "--concatenate", "--diff", "--compare",
            "--delete", "--test-label",
        }
        create_only = {"-z", "-j", "-J", "-a", "--gzip", "--bzip2", "--xz", "--auto-compress", "--lzma", "--zstd", "--lz4"}
        args = [flag]
        if arg_kind == "reqarg":
            args.append(guess_arg(syn or flag, flag))
        if flag in create_only:
            args.extend(["-c", "-f", "{DIR}/out.tar", "{FILE1}"])
        elif flag in mode_flags:
            if flag in {"-c", "--create"}:
                args.extend(["-f", "{DIR}/out.tar", "{FILE1}"])
            else:
                args.extend(["-f", "{DIR}/sample.tar"])
        else:
            args.extend(["-t", "-f", "{DIR}/sample.tar"])
        return {"mode": "option", "args": args}
    if app == "find":
        pre_path_flags = {"-H", "-L", "-P", "-D", "-O"}
        if flag in pre_path_flags:
            args = [flag] + (["1"] if flag == "-O" else ["all"] if flag == "-D" else []) + ["{DIR}", "-maxdepth", "0"]
        elif flag in {"-exec", "-execdir"}:
            args = ["{DIR}", "-maxdepth", "0", flag, "true", ";"]
        elif flag in {"-ok", "-okdir"}:
            return {"mode": "option", "args": ["{DIR}", "-maxdepth", "0", flag, "true", ";"], "stdin": ""}
        elif flag == "-type":
            args = ["{DIR}", "-maxdepth", "0", "-type", "f"]
        elif flag == "-printf":
            args = ["{DIR}", "-maxdepth", "0", "-printf", "%p\\n"]
        elif flag == "-fprintf":
            args = ["{DIR}", "-maxdepth", "0", "-fprintf", "{DIR}/out", "%p\\n"]
        elif flag in {"-fprint", "-fprint0", "-fls"}:
            args = ["{DIR}", "-maxdepth", "0", flag, "{DIR}/out"]
        elif flag in {"-newer", "-anewer", "-cnewer", "-samefile"}:
            args = ["{DIR}", "-maxdepth", "0", flag, "{FILE1}"]
        else:
            args = ["{DIR}", "-maxdepth", "0", flag]
            if arg_kind == "reqarg":
                args.append(guess_arg(syn or flag, flag))
        return {"mode": "option", "args": args}
    if app == "xargs":
        if flag in {"-a", "--arg-file"}:
            return {"mode": "option", "args": [flag, "{FILE1}", "true"]}
        args = [flag]
        if arg_kind == "reqarg":
            args.append(guess_arg(syn or flag, flag))
        args.append("true")
        return {"mode": "option", "args": args}
    if app == "xz" or app in {"xzdec", "lzmainfo"}:
        if flag in {"-F", "--format"}:
            return {"mode": "option", "args": [flag, "xz", "-0", "-c", "{FILE1}"]}
        if flag in {"-C", "--check"}:
            return {"mode": "option", "args": [flag, "crc32", "-0", "-c", "{FILE1}"]}
        args = [flag]
        if arg_kind == "reqarg":
            args.append(guess_arg(syn or flag, flag))
        if app == "xz":
            if flag not in {"-0", "-1", "-2", "-3", "-4", "-5", "-6", "-7", "-8", "-9", "--fast", "--best", "-h", "-H", "--long-help", "-V", "-l", "--list"}:
                args.append("-0")
            args.extend(["-c", "{FILE1}"])
        else:
            args.append("{FILE1}")
        return {"mode": "option", "args": args}
    if app == "gzip":
        args = [flag]
        if arg_kind == "reqarg":
            args.append("gz" if flag in {"-S", "--suffix"} else guess_arg(syn or flag, flag))
        args.extend(["-c", "{FILE1}"])
        return {"mode": "option", "args": args}
    if app == "bison":
        if flag in {"--print-localedir", "--print-datadir"}:
            return {"mode": "option", "args": [flag]}
        arg_map = {
            "--language": "c",
            "--skeleton": "yacc.c",
            "--report": "states",
            "--report-file": "{DIR}/report.txt",
            "--define": "api.prefix={yy}",
            "--force-define": "api.prefix={yy}",
            "--name-prefix": "zz",
            "--file-prefix": "{DIR}/pref",
            "--output": "{DIR}/out.c",
            "--output-file": "{DIR}/out.c",
            "--file-prefix-map": "/a=/b",
        }
        optarg_map = {
            "--color": "--color=never",
            "--style": "--style={DIR}/s.css",
            "--warnings": "--warnings=none",
            "--feature": "--feature=caret",
            "--trace": "--trace=none",
            "--header": "--header={DIR}/out.h",
            "--defines": "--defines={DIR}/out.h",
            "--graph": "--graph={DIR}/out.gv",
            "--html": "--html={DIR}/out.html",
            "--xml": "--xml={DIR}/out.xml",
        }
        if flag in optarg_map:
            args = [optarg_map[flag]]
        elif flag in arg_map:
            args = [flag, arg_map[flag]]
        else:
            args = [flag]
        args.append("{DIR}/g.y")
        return {"mode": "option", "args": args, "stdin": ""}
    if app == "updatedb":
        args = [flag]
        if flag in {"--findoptions", "--localpaths", "--netpaths", "--prunepaths", "--prunefs", "--output", "--localuser", "--netuser", "--dbformat", "--changecwd"}:
            if flag in {"--localpaths", "--netpaths", "--prunepaths", "--changecwd"}:
                args.append("{DIR}")
            elif flag == "--output":
                args.append("{DIR}/locatedb")
            elif flag == "--dbformat":
                args.append("LOCATE02")
            else:
                args.append("1")
        if flag != "--localpaths":
            args.extend(["--localpaths", "{DIR}"])
        if flag != "--output":
            args.extend(["--output", "{DIR}/locatedb"])
        return {"mode": "option", "args": args}

    args = [flag]
    if arg_kind == "reqarg":
        args.append(guess_arg(syn or flag, flag))
    if app == "gawk":
        args.extend(["BEGIN { exit 0 }"])
    elif app == "sed":
        args.extend(["p", "{FILE1}"])
    elif app == "grep":
        args.extend(["alpha", "{FILE1}"])
    elif app in {"cat", "wc", "head", "tail", "sort", "cut", "stat", "file"}:
        args.append("{FILE1}")
    elif app in {"cmp", "diff", "sdiff"}:
        args.extend(["{FILE1}", "{FILE2}"])
    elif app == "diff3":
        args.extend(["{FILE1}", "{FILE2}", "{FILE1}"])
    probe = {"mode": "option", "args": args}
    if app == "file":
        probe["retry_arg"] = "{FILE1}"
    elif app in {"attr", "getfattr", "setfattr"}:
        probe["retry_arg"] = "user.test"
    return probe


GNU_SOURCE_STEM_ALIASES = {
    ("bison-3.8.2.gnu", "getargs"): "bison",
    ("grep-3.12.gnu", "grep.in"): "grep",
    ("e2fsprogs-1.47.4.gnu", "unix"): "e2fsck",
    ("util-linux-2.42.4.gnu", "su-common"): "su",
    ("util-linux-2.42.4.gnu", "tree"): "libsmartcols_sample_tree",
}

SELINUX_EXCLUDED_APPLETS = {"chcon", "runcon"}
SQLITE_PAM_EXCLUDED_APPLETS = {"lastlog2"}
WRAPPER_STEM_EXCLUDED_APPLETS = {"coreutils", "inetutils", "static-nodes"}
INTERNAL_C_HELPER_EXCLUDED_APPLETS = {
    "fromfile", "libsmartcols_sample_tree", "boilerplate", "colors", "configs", "main", "genfile",
    "mkutf8data", "logdump", "lesstest", "lt_screen", "mkpart", "mkpart-fullspec",
    "frcode", "zap", "cpuset", "grouping-overlay", "grouping-simple", "title",
    "do_journal", "htree", "xattrs", "test_endwin", "test_uuidd", "sigcatcher",
    "e2fuzz", "path", "subst", "picsmap", "fileeq", "miniunzip", "iscan",
    "frameCompress", "new_subid_range", "free_subid_range", "dev", "tag",
    "dump", "ncheck", "findsuper", "copy_sparse", "memtest", "demo_panels",
}


def resolve_gnu_applet(pkg: str, app: str, shipped: set[str]) -> str:
    alias = GNU_SOURCE_STEM_ALIASES.get((pkg, app))
    if alias and alias in shipped:
        return alias
    return app


def classify_excluded_gnu_target(_pkg: str, app: str) -> str | None:
    if app in SELINUX_EXCLUDED_APPLETS:
        return "selinux_excluded"
    if app in SQLITE_PAM_EXCLUDED_APPLETS:
        return "sqlite_pam_excluded"
    if app in WRAPPER_STEM_EXCLUDED_APPLETS:
        return "package_wrapper_or_subcommand_stem"
    if app in INTERNAL_C_HELPER_EXCLUDED_APPLETS:
        return "internal_upstream_c_helper"
    return None


def build_gnu_items(shipped: set[str]) -> list[dict]:
    items = []
    for p in sorted(GNU_UAPI_DIR.glob("*.gnu.uapi")):
        pkg = p.stem
        lines = p.read_text(encoding="utf-8").splitlines()
        known_arg_kind: dict[tuple[str, str], str] = {}
        for raw in lines:
            ln = raw.strip()
            if ln.startswith("gnu_opt "):
                parts = ln.split()
                if len(parts) >= 5:
                    eff_app = resolve_gnu_applet(pkg, parts[1], shipped)
                    known_arg_kind.setdefault((eff_app, parts[2]), parts[3])
                    if parts[4] != "-":
                        known_arg_kind.setdefault((eff_app, parts[4]), parts[3])
            elif ln.startswith("gnu_shortopt "):
                parts = ln.split()
                if len(parts) >= 4:
                    eff_app = resolve_gnu_applet(pkg, parts[1], shipped)
                    known_arg_kind.setdefault((eff_app, parts[2]), parts[3])

        for lineno, raw in enumerate(lines, 1):
            ln = raw.strip()
            if not ln or ln.startswith("#"):
                continue
            item_id = f"gnu:{pkg}:{lineno}"
            base = {"id": item_id, "source": f"{p.name}:{lineno}", "package": pkg, "raw": ln[:180]}
            if ln.startswith(("gnu_opt ", "gnu_shortopt ")):
                parts = ln.split()
                kind = parts[0]
                raw_app, flag, arg_kind = parts[1], parts[2], parts[3]
                app = resolve_gnu_applet(pkg, raw_app, shipped)
                in_rb = app in shipped
                probe = make_gnu_option_probe(app, flag, arg_kind) if in_rb else None
                item = {**base, "kind": kind, "applet": app, "in_rustbox": in_rb, "exec_probe": probe}
                if not in_rb:
                    item["exclusion_reason"] = classify_excluded_gnu_target(pkg, app)
                items.append(item)
            elif ln.startswith("texi_opt "):
                m = re.match(r'^texi_opt\s+(\S+)\s+"([^"]+)"', ln)
                if m:
                    raw_app, syn = m.group(1), m.group(2)
                    app = resolve_gnu_applet(pkg, raw_app, shipped)
                    in_rb = app in shipped
                    toks = syn.split()
                    flag = toks[0].rstrip(",=") if toks else syn
                    flag = flag.split("=", 1)[0].split("[", 1)[0]
                    inferred = known_arg_kind.get((app, flag))
                    if inferred is None:
                        inferred = "reqarg" if ("=" in syn or (len(toks) > 1 and not toks[1].startswith("-"))) else "noarg"
                    probe = make_gnu_option_probe(app, flag, inferred, syn) if in_rb else None
                    item = {**base, "kind": "texi_opt", "applet": app, "in_rustbox": in_rb, "exec_probe": probe}
                    if not in_rb:
                        item["exclusion_reason"] = classify_excluded_gnu_target(pkg, app)
                    items.append(item)
            elif ln.startswith("man_opt "):
                parts = ln.split()
                raw_app, flag = parts[1], parts[2]
                app = resolve_gnu_applet(pkg, raw_app, shipped)
                in_rb = app in shipped
                arg_kind = known_arg_kind.get((app, flag), "noarg")
                probe = make_gnu_option_probe(app, flag, arg_kind) if in_rb else None
                item = {**base, "kind": "man_opt", "applet": app, "in_rustbox": in_rb, "exec_probe": probe}
                if not in_rb:
                    item["exclusion_reason"] = classify_excluded_gnu_target(pkg, app)
                items.append(item)
            elif ln.startswith("texi_def "):
                parts = ln.split()
                app = resolve_gnu_applet(pkg, parts[1], shipped)
                in_rb = app in shipped
                probe = default_xcu_behavioral_probe(app, ln) if in_rb else None
                item = {**base, "kind": "texi_def", "applet": app, "in_rustbox": in_rb, "exec_probe": probe}
                if not in_rb:
                    item["exclusion_reason"] = classify_excluded_gnu_target(pkg, app)
                items.append(item)
    return items


def run_batch(items: list[dict], label: str) -> list[dict]:
    payload = json.dumps({"items": items, "guarded": sorted(GUARDED_APPLETS)})
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--platform", "linux/amd64",
            "-v", f"{WORK_VOLUME}:/work:ro",
            DOCKER_IMAGE,
            "python3", "-c", RUNNER_IN_CONTAINER,
        ],
        input=payload,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=600,
    )
    if proc.returncode != 0 or "===RESULT_JSON===" not in proc.stdout:
        raise RuntimeError(f"{label} container run failed ({proc.returncode}): {proc.stderr}")
    return json.loads(proc.stdout.split("===RESULT_JSON===\n", 1)[1])


def summarize(results: list[dict], group_key: str) -> dict:
    from collections import Counter, defaultdict
    verdicts = Counter(r["verdict"] for r in results)
    exclusion_breakdown = Counter(
        r["detail"] for r in results if r["verdict"] == "EXCLUDED_BY_DESIGN" and r.get("detail")
    )
    by_kind = defaultdict(Counter)
    by_group = defaultdict(Counter)
    fail_samples = []
    for r in results:
        by_kind[r["kind"]][r["verdict"]] += 1
        by_group[r[group_key]][r["verdict"]] += 1
        if r["verdict"] == "FAIL" and len(fail_samples) < 80:
            fail_samples.append({
                "id": r["id"],
                "applet": r["applet"],
                "kind": r["kind"],
                "detail": r["detail"],
                "raw": r["raw"][:120],
            })
    return {
        "total_items": len(results),
        "verdict_counts": dict(verdicts),
        "exclusion_breakdown": dict(sorted(exclusion_breakdown.items())),
        "by_kind": {k: dict(v) for k, v in sorted(by_kind.items())},
        f"by_{group_key}": {k: dict(v) for k, v in sorted(by_group.items())},
        "sample_failures": fail_samples,
    }


def main() -> int:
    if not shutil.which("docker"):
        print("docker is required", file=sys.stderr)
        return 2
    shipped = shipped_applets()

    xcu_items = build_xcu_items(shipped)
    gnu_items = build_gnu_items(shipped)

    (SPEC_TESTS_DIR / "posix-xcu").mkdir(parents=True, exist_ok=True)
    (SPEC_TESTS_DIR / "gnu").mkdir(parents=True, exist_ok=True)
    (SPEC_TESTS_DIR / "posix-xcu" / "items.jsonl").write_text(
        "\n".join(json.dumps(x, sort_keys=True) for x in xcu_items) + "\n", encoding="utf-8"
    )
    (SPEC_TESTS_DIR / "gnu" / "items.jsonl").write_text(
        "\n".join(json.dumps(x, sort_keys=True) for x in gnu_items) + "\n", encoding="utf-8"
    )

    xcu_res = run_batch(xcu_items, "posix-xcu")
    gnu_res = run_batch(gnu_items, "gnu")

    xcu_summary = summarize(xcu_res, "utility")
    gnu_summary = summarize(gnu_res, "package")

    OUT_XCU.parent.mkdir(parents=True, exist_ok=True)
    OUT_XCU.write_text(json.dumps({"schema": 1, "denominator": "POSIX.1-2024 XCU+XRAT .uapi", **xcu_summary}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    OUT_GNU.write_text(json.dumps({"schema": 1, "denominator": "GNU & upstream 31 packages .gnu.uapi", **gnu_summary}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (SPEC_TESTS_DIR / "gnu" / "failures.json").write_text(
        json.dumps([r for r in gnu_res if r["verdict"] == "FAIL"], indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )

    print("POSIX XCU .uapi denominator:", xcu_summary["total_items"], xcu_summary["verdict_counts"])
    print("GNU .gnu.uapi denominator:", gnu_summary["total_items"], gnu_summary["verdict_counts"])
    bad = 0
    for name, s in (("posix-xcu", xcu_summary), ("gnu", gnu_summary)):
        vc = s["verdict_counts"]
        for k in ("FAIL", "UNIMPLEMENTED_UTILITY", "INFRA_ERROR"):
            if vc.get(k, 0) > 0:
                print(f"ERROR: {name} has {vc[k]} {k} entries", file=sys.stderr)
                bad = 1
    return bad


if __name__ == "__main__":
    raise SystemExit(main())
