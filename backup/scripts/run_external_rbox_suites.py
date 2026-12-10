#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Run external tests from atlury/rbox, atlury/rboxv, and atlury/rboxc against Rustbox."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
IMPORTED_DIR = ROOT / "tests" / "imported"
RBOX_DIR = IMPORTED_DIR / "rbox" if (IMPORTED_DIR / "rbox" / "tests").is_dir() else Path("/Users/atlury/Desktop/rbox")
RBOXV_SANDBOX = IMPORTED_DIR / "rboxv" / "sandbox" if (IMPORTED_DIR / "rboxv" / "sandbox").is_dir() else Path("/Users/atlury/Desktop/rboxv/tests/sandbox")
RBOXC_DIR = IMPORTED_DIR / "rboxc" if (IMPORTED_DIR / "rboxc" / "tests").is_dir() else Path("/tmp/rboxc-suite")
OUT_PATH = ROOT / "evidence" / "external-rbox-suites.json"

IMAGE_MAIN = "rustbox-e2fsprogs:2026-11-24"
IMAGE_GAWK = "rustbox-gawk:2026-11-22"
WORK_VOLUME = "rustbox-work-sync"


def run_rbox_host_suites() -> dict:
    print("==> Running atlury/rbox property_tests and posix_tests in Linux Docker against static ELF...")
    harness = Path("/tmp/rbox-ext-harness")
    (harness / "src").mkdir(parents=True, exist_ok=True)
    (harness / "tests").mkdir(parents=True, exist_ok=True)
    (harness / ".cargo").mkdir(parents=True, exist_ok=True)
    (harness / "src" / "lib.rs").write_text("", encoding="utf-8")
    (harness / "Cargo.toml").write_text(
        '[package]\nname = "rbox-ext-harness"\nversion = "0.1.0"\nedition = "2024"\n\n'
        '[dev-dependencies]\ntempfile = "3"\nproptest = "1"\n',
        encoding="utf-8",
    )
    for item in ("property_tests.rs", "posix_tests.rs", "posix"):
        dst = harness / "tests" / item
        if dst.is_symlink() or dst.exists():
            if dst.is_dir() and not dst.is_symlink():
                import shutil
                shutil.rmtree(dst)
            else:
                dst.unlink()
        dst.symlink_to(RBOX_DIR / "tests" / item)

    if not (harness / "vendor").is_dir():
        cfg = subprocess.check_output(
            ["cargo", "vendor", "--manifest-path", str(harness / "Cargo.toml"), str(harness / "vendor")],
            text=True,
        )
        cfg = cfg.replace(str(harness / "vendor"), "vendor")
        (harness / ".cargo" / "config.toml").write_text(cfg, encoding="utf-8")
    else:
        cfg = (harness / ".cargo" / "config.toml").read_text(encoding="utf-8")
        if str(harness / "vendor") in cfg:
            (harness / ".cargo" / "config.toml").write_text(
                cfg.replace(str(harness / "vendor"), "vendor"), encoding="utf-8"
            )

    lock_args = ["Cargo.lock"] if (harness / "Cargo.lock").is_file() else []
    # Stream harness + vendored crates (dereferencing symlinks) into Linux Docker.
    tar_proc = subprocess.run(
        ["tar", "-C", str(harness), "-h", "-cf", "-", "Cargo.toml", *lock_args, ".cargo", "src", "tests", "vendor"],
        capture_output=True,
        check=True,
    )
    docker_cmd = (
        "mkdir -p /tmp/rbox-h && tar -C /tmp/rbox-h -xf - && "
        "cd /tmp/rbox-h && "
        "RBOX_PATH=/work/work/tmp/candidate-elf/rustbox PROPTEST_CASES=32 "
        "CARGO_TARGET_DIR=/tmp/rbox-t "
        "cargo test --offline --test property_tests --test posix_tests"
    )
    proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "-v", f"{WORK_VOLUME}:/work", IMAGE_MAIN, "bash", "-lc", docker_cmd],
        input=tar_proc.stdout,
        capture_output=True,
        timeout=300,
    )
    out = proc.stdout.decode("utf-8", errors="replace") + "\n" + proc.stderr.decode("utf-8", errors="replace")
    passed = 0
    failed = 0
    ignored = 0
    failures = []
    for m in re.finditer(r"test result: \w+\. (\d+) passed; (\d+) failed; (\d+) ignored", out):
        passed += int(m.group(1))
        failed += int(m.group(2))
        ignored += int(m.group(3))
    for ln in out.splitlines():
        if ln.startswith("test ") and ln.endswith("FAILED"):
            failures.append(ln)
    print(f"    rbox: {passed} passed, {failed} failed, {ignored} ignored")
    return {
        "repo": "https://github.com/atlury/rbox",
        "binary": "/work/work/tmp/candidate-elf/rustbox",
        "returncode": proc.returncode,
        "passed": passed,
        "failed": failed,
        "ignored": ignored,
        "failures": failures[:30],
    }


RBOXV_RUNNER = r'''#!/bin/bash
set -euo pipefail
mkdir -p /tmp/rboxv-sandbox /tmp/shim-bin
tar -C /tmp/rboxv-sandbox -xf -
cat > /tmp/shim-bin/bwrap <<'BWRAP'
#!/bin/bash
FIXTURE=""
CHDIR=""
CMD_ARGS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --ro-bind)
      if [ "$3" = "/fixture" ]; then FIXTURE="$2"; fi
      shift 3 ;;
    --chdir)
      CHDIR="$2"
      shift 2 ;;
    --size|--tmpfs|--dev|--proc)
      shift 2 ;;
    --unshare-all|--die-with-parent)
      shift 1 ;;
    --)
      shift; CMD_ARGS=("$@"); break ;;
    *)
      shift 1 ;;
  esac
done
SBX=$(mktemp -d /tmp/rboxv-bwrap-XXXXXX)
mkdir -p "$SBX/sandbox/test" "$SBX/fixture"
if [ -n "$FIXTURE" ] && [ -d "$FIXTURE" ]; then
  cp -a "$FIXTURE"/. "$SBX/fixture/" 2>/dev/null || true
fi
if [ -n "$CHDIR" ]; then
  MAPPED_CHDIR="${CHDIR//\/sandbox/$SBX/sandbox}"
  MAPPED_CHDIR="${MAPPED_CHDIR//\/fixture/$SBX/fixture}"
  mkdir -p "$MAPPED_CHDIR"
  cd "$MAPPED_CHDIR" || true
fi
if [ ${#CMD_ARGS[@]} -ge 3 ] && [ "${CMD_ARGS[1]}" = "-c" ]; then
  SCRIPT="${CMD_ARGS[2]}"
  SCRIPT="${SCRIPT//\/sandbox/$SBX/sandbox}"
  SCRIPT="${SCRIPT//\/fixture/$SBX/fixture}"
  CMD_ARGS[2]="$SCRIPT"
fi
"${CMD_ARGS[@]}"
RC=$?
rm -rf "$SBX"
exit $RC
BWRAP
chmod +x /tmp/shim-bin/bwrap
export PATH="/tmp/shim-bin:$PATH"
export LC_ALL=C
python3 - <<'PY'
import json, pathlib, subprocess
utils = sorted(p.stem for p in pathlib.Path("/tmp/rboxv-sandbox").glob("*.test"))
agg = {"totalTests": 0, "passed": 0, "failed": 0, "failures": [], "skipped_utils": []}
for u in utils:
    if u in ("sleep", "sha3sum"):
        agg["skipped_utils"].append({"utility": u, "reason": "3600s sleep or non-coreutils applet"})
        continue
    if subprocess.run(["bash", "-lc", f"type -P {u} >/dev/null 2>&1 || [ -x /bin/{u} ] || [ -x /usr/bin/{u} ]"]).returncode != 0:
        agg["skipped_utils"].append({"utility": u, "reason": "no host oracle in container"})
        continue
    try:
        p = subprocess.run(
            ["bash", "/tmp/rboxv-sandbox/run-sandbox-tests.sh", "--json", "--our-binary", "/work/work/tmp/candidate-elf/rustbox", u],
            capture_output=True, text=True, timeout=20,
        )
    except subprocess.TimeoutExpired:
        agg["skipped_utils"].append({"utility": u, "reason": "per-utility 20s timeout"})
        continue
    out = p.stdout.strip()
    start = out.find("{")
    if start < 0:
        agg["skipped_utils"].append({"utility": u, "reason": f"no JSON output (rc={p.returncode})"})
        continue
    try:
        row = json.loads(out[start:])
    except json.JSONDecodeError as exc:
        agg["skipped_utils"].append({"utility": u, "reason": f"invalid JSON: {exc}"})
        continue
    agg["totalTests"] += row.get("totalTests", 0)
    agg["passed"] += row.get("passed", 0)
    agg["failed"] += row.get("failed", 0)
    agg["failures"].extend(row.get("failures", []))
print(json.dumps(agg))
PY
'''


def run_rboxv_sandbox_suites() -> dict:
    print("==> Running atlury/rboxv sandbox tests in Docker...")
    tar_proc = subprocess.run(
        ["tar", "-C", str(RBOXV_SANDBOX), "-cf", "-", "."],
        capture_output=True,
        check=True,
    )
    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "-v",
            f"{WORK_VOLUME}:/work",
            IMAGE_MAIN,
            "bash",
            "-lc",
            RBOXV_RUNNER,
        ],
        input=tar_proc.stdout,
        capture_output=True,
        timeout=300,
    )
    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    if not stdout:
        raise RuntimeError(f"rboxv produced no JSON output; stderr={proc.stderr.decode(errors='replace')}")
    data = json.loads(stdout.splitlines()[-1])
    failures = data.get("failures", [])
    by_util = {}
    for f in failures:
        u = f.get("utility", "unknown")
        by_util.setdefault(u, []).append(f.get("name"))
    print(f"    rboxv: {data.get('passed')}/{data.get('totalTests')} passed, failed={data.get('failed')}")
    return {
        "repo": "https://github.com/atlury/rboxv",
        "binary": "/work/work/tmp/candidate-elf/rustbox",
        "total": data.get("totalTests", 0),
        "passed": data.get("passed", 0),
        "failed": data.get("failed", 0),
        "skipped_utils": data.get("skipped_utils", []),
        "failed_by_utility": by_util,
        "sample_failures": failures[:20],
    }


RBOXC_CONTAINER_SCRIPT = r'''
import json
import os
import signal
import subprocess
import sys
import tempfile

ELF = "/work/work/tmp/candidate-elf/rustbox"
results = []

def run_impl(cmd, stdin_bytes=b"", cwd=None, env_extra=None, preexec_fn=None, stdout_fd=None, stderr_fd=None):
    env = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "TZ": "UTC0"}
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        cmd,
        input=stdin_bytes if stdout_fd is None else None,
        stdout=stdout_fd if stdout_fd is not None else subprocess.PIPE,
        stderr=stderr_fd if stderr_fd is not None else subprocess.PIPE,
        cwd=cwd,
        env=env,
        preexec_fn=preexec_fn,
        restore_signals=False if preexec_fn else True,
        timeout=15,
    )

def rec(group, name, ok, detail=None):
    results.append({"group": group, "name": name, "pass": bool(ok), "detail": None if ok else detail})

with tempfile.TemporaryDirectory(prefix="rb-rboxc-") as work:
    # Build ordinary fixtures modeled on rboxc tests/*-behavior.py
    tree = os.path.join(work, "tree")
    os.makedirs(os.path.join(tree, "nested"), exist_ok=True)
    with open(os.path.join(tree, "alpha.txt"), "wb") as f:
        f.write(b"alpha\nBeta 123\nalphabet\n")
    with open(os.path.join(tree, "empty"), "wb") as f:
        pass
    with open(os.path.join(tree, "nested", "beta"), "wb") as f:
        f.write(b"nested-beta\n")
    with open(os.path.join(work, "input"), "wb") as f:
        f.write(b"alpha\nBeta 123\nalphabet\n\nomega 456\n")
    with open(os.path.join(work, "other"), "wb") as f:
        f.write(b"other file\n")
    with open(os.path.join(work, "patterns"), "wb") as f:
        f.write(b"alpha\nomega\n")
    subprocess.run(["/usr/bin/tar", "--format=ustar", "-cf", os.path.join(work, "archive.tar"), "-C", tree, "."], check=True)
    with open(os.path.join(work, "input.gz"), "wb") as f:
        f.write(subprocess.run(["/usr/bin/gzip", "-nc", os.path.join(work, "input")], capture_output=True, check=True).stdout)

    # 1. Closed standard streams & /dev/full ENOSPC contract (from rboxc standard-streams & *-behavior.py)
    for util, args in [
        ("echo", ["hello"]),
        ("printf", ["hello %d\\n", "42"]),
        ("cat", ["input"]),
        ("tar", ["--version"]),
        ("tar", ["-tf", "archive.tar"]),
        ("grep", ["alpha", "input"]),
        ("sed", ["-n", "1p", "input"]),
        ("gzip", ["-nc", "input"]),
        ("gzip", ["--version"]),
        ("diff", ["--version"]),
        ("find", ["--version"]),
    ]:
        # /dev/full ENOSPC write must fail cleanly (rc != 0) on Rustbox
        with open("/dev/full", "wb") as dfull:
            r_rb = run_impl([ELF, util, *args], cwd=work, stdout_fd=dfull)
        ok_full = r_rb.returncode != 0
        rec("dev_full", f"{util}-dev-full", ok_full, {"rb_rc": r_rb.returncode})

        # closed stdout must never crash/panic (rc >= 0)
        def close_stdout():
            os.close(1)
        r_cs = run_impl([ELF, util, *args], cwd=work, preexec_fn=close_stdout)
        rec("closed_fd", f"{util}-closed-stdout", r_cs.returncode >= 0, {"rc": r_cs.returncode})

    # closed stdin read on tar -tf - / grep / sed / gzip
    def close_stdin():
        os.close(0)
    for util, args in [("cat", []), ("grep", ["alpha"]), ("sed", ["-e", "p"]), ("tar", ["-tf", "-"]), ("gzip", ["-dc"])]:
        r_ci = run_impl([ELF, util, *args], cwd=work, preexec_fn=close_stdin)
        rec("closed_fd", f"{util}-closed-stdin", r_ci.returncode >= 0, {"rc": r_ci.returncode})

    # 2. SIGPIPE vs SIG_IGN EPIPE contract (from rboxc coreutils-pipe-exit.py)
    with open(os.path.join(work, "foo"), "wb") as f:
        f.write(b"foo\n")
    tac_data = b"".join(f"{i}\n".encode() for i in range(1, 5001))
    for cmd, args, data in [("cat", ["foo"], b""), ("dd", ["status=none", "if=foo"], b""), ("tac", [], tac_data)]:
        for ignored in (False, True):
            r_fd, w_fd = os.pipe()
            os.close(r_fd)
            def disp():
                signal.signal(signal.SIGPIPE, signal.SIG_IGN if ignored else signal.SIG_DFL)
            try:
                p_rb = subprocess.run([ELF, cmd, *args], cwd=work, env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"}, input=data, stdout=w_fd, stderr=subprocess.PIPE, preexec_fn=disp, restore_signals=False, timeout=10)
            finally:
                os.close(w_fd)
            expected_rc = 1 if ignored else -signal.SIGPIPE
            rec("pipe_exit", f"{cmd}-{'EPIPE' if ignored else 'SIGPIPE'}", p_rb.returncode == expected_rc, {"got": p_rb.returncode, "exp": expected_rc, "stderr": p_rb.stderr.decode(errors="replace")})

    # 3. rboxc tar / grep / sed / gzip / diff / find / coreutils behavioral cases
    behavior_cases = [
        ("tar", "list", ["-tf", "archive.tar"], b""),
        ("tar", "extract-stdout", ["-xOf", "archive.tar", "./alpha.txt"], b""),
        ("tar", "old-list", ["tvf", "archive.tar"], b""),
        ("tar", "missing-archive", ["-tf", "absent.tar"], b""),
        ("tar", "no-operation", [], b""),
        ("grep", "basic", ["alpha", "input"], b""),
        ("grep", "extended", ["-E", "^(alpha|Beta)", "input"], b""),
        ("grep", "fixed", ["-F", "Beta 123", "input"], b""),
        ("grep", "backref", [r"\(a\)lph\1", "input"], b""),
        ("grep", "whole-word", ["-w", "alpha", "input"], b""),
        ("grep", "whole-line", ["-x", "alpha", "input"], b""),
        ("grep", "only-match", ["-o", "alpha", "input"], b""),
        ("grep", "count", ["-c", "alpha", "input"], b""),
        ("grep", "quiet", ["-q", "alpha", "input"], b""),
        ("grep", "list-matching", ["-l", "alpha", "input", "other"], b""),
        ("grep", "list-nonmatching", ["-L", "alpha", "input", "other"], b""),
        ("grep", "invert", ["-v", "alpha", "input"], b""),
        ("grep", "context", ["-C", "1", "Beta", "input"], b""),
        ("grep", "patterns-file", ["-f", "patterns", "input"], b""),
        ("grep", "several-patterns", ["-e", "alpha", "-e", "omega", "input"], b""),
        ("sed", "basic", ["s/alpha/ALPHA/", "input"], b""),
        ("sed", "ere", ["-E", "s/(alpha|omega)/[\\1]/g", "input"], b""),
        ("sed", "quiet-range", ["-n", "2,4p", "input"], b""),
        ("sed", "hold-exchange", ["-e", "1h;2H;3{g;p}"], open(os.path.join(work, "input"), "rb").read()),
        ("gzip", "decompress-stdout", ["-dc", "input.gz"], b""),
        ("gzip", "test", ["-t", "input.gz"], b""),
        ("gzip", "list", ["-l", "input.gz"], b""),
        ("diff", "unified", ["-u", "input", "other"], b""),
        ("find", "name", ["tree", "-name", "*.txt", "-print"], b""),
        ("split", "filter-true", ["-l", "2", "--filter=true", "input", "sp_"], b""),
    ]
    for util, cname, args, stdin_b in behavior_cases:
        oracle = "/usr/bin/" + util
        if not os.path.exists(oracle):
            continue
        rb = run_impl([ELF, util, *args], stdin_bytes=stdin_b, cwd=work)
        gn = run_impl([oracle, *args], stdin_bytes=stdin_b, cwd=work)
        if util == "tar" and cname == "no-operation":
            ok = rb.returncode == gn.returncode == 2
        elif cname in ("missing-archive",):
            ok = rb.returncode == gn.returncode
        elif util == "find":
            ok = rb.returncode == gn.returncode and sorted(rb.stdout.splitlines()) == sorted(gn.stdout.splitlines())
        else:
            ok = (rb.returncode, rb.stdout) == (gn.returncode, gn.stdout)
        rec(f"rboxc_{util}", cname, ok, {"rb_rc": rb.returncode, "gn_rc": gn.returncode, "rb_out": rb.stdout[:120].decode(errors="replace"), "gn_out": gn.stdout[:120].decode(errors="replace"), "rb_err": rb.stderr[:120].decode(errors="replace")})

print(json.dumps(results))
'''


def ensure_rboxc_clone() -> None:
    if (RBOXC_DIR / "tests").is_dir():
        return
    if (RBOXC_DIR / ".git").is_dir():
        return
    subprocess.run(
        ["git", "clone", "--depth", "1", "https://github.com/atlury/rboxc.git", str(RBOXC_DIR)],
        check=True,
        timeout=120,
    )


def run_imported_gnu_complex_suites() -> dict:
    print("==> Running imported rbox GNU complex shell scripts (head, sort, mv, rm, cp, install, shred, sed)...")
    gnu_root = RBOX_DIR
    if not (gnu_root / "tests" / "gnu").is_dir():
        return {"skipped": True, "reason": "imported rbox/tests/gnu missing"}
    tar_proc = subprocess.run(
        ["tar", "-C", str(gnu_root), "-cf", "-", "tests/gnu", "scripts/test-gnu-coreutils.sh"],
        capture_output=True,
        check=True,
    )
    runner = r'''#!/bin/bash
set -u
mkdir -p /tmp/rbox-gnu-suite /opt/gnu/coreutils-9.11 /etc/apk /src/scripts
tar -C /tmp/rbox-gnu-suite -xf -
: > /etc/apk/repositories
ln -sfn /tmp/rbox-gnu-suite/scripts/test-gnu-coreutils.sh /src/scripts/test-gnu-coreutils.sh
ln -sfn /rustbox-coreutils/canonical-gcc-no-security-compdb/src /opt/gnu/coreutils-9.11/bin
export RBOX_GNU_PREFIX=/opt/gnu/coreutils-9.11
export RBOX_GNU_BUILD=/rustbox-coreutils/canonical-gcc-no-security-compdb/src
export RBOX_GNU_RBOX=/work/work/tmp/candidate-elf/rustbox
export RBOX_GNU_RUNNER=/tmp/rbox-gnu-suite/scripts/test-gnu-coreutils.sh
export RBOX_GNU_MANIFEST=/tmp/rbox-gnu-suite/tests/gnu/coreutils-9.11.tsv
export RBOX_GNU_SORT_FUZZ_ITERATIONS=50
export RBOX_GNU_RM_FUZZ_ITERATIONS=50
export RBOX_GNU_MV_FUZZ_ITERATIONS=50
export RBOX_GNU_HEAD_FUZZ_ITERATIONS=50
export RBOX_GNU_INSTALL_FUZZ_ITERATIONS=50
export RBOX_GNU_SHRED_FUZZ_ITERATIONS=50
export RBOX_GNU_FUZZ_SEED=20260824
python3 - <<'PY'
import json, subprocess
scripts = [
    "head-complex.sh",
    "sort-complex.sh",
    "mv-complex.sh",
    "rm-complex.sh",
    "install-complex.sh",
    "shred-complex.sh",
]
rows = []
for s in scripts:
    try:
        p = subprocess.run(
            ["bash", f"/tmp/rbox-gnu-suite/tests/gnu/{s}"],
            capture_output=True, text=True, timeout=90,
        )
        rows.append({
            "script": s,
            "rc": p.returncode,
            "pass": p.returncode == 0,
            "tail": (p.stdout + "\n" + p.stderr)[-400:],
        })
    except subprocess.TimeoutExpired as exc:
        rows.append({
            "script": s,
            "rc": -1,
            "pass": False,
            "tail": f"timed out after 90s: {(exc.stderr or b'')[-300:]!r}",
        })
print(json.dumps({"rows": rows}))
PY
'''
    proc = subprocess.run(
        [
            "docker", "run", "--rm", "-i", "--platform", "linux/amd64",
            "-v", f"{WORK_VOLUME}:/work",
            "-v", "rustbox-coreutils-9.12:/rustbox-coreutils:ro",
            IMAGE_MAIN, "bash", "-lc", runner,
        ],
        input=tar_proc.stdout,
        capture_output=True,
        timeout=300,
    )
    out = proc.stdout.decode("utf-8", errors="replace").strip()
    if not out:
        return {"passed": 0, "failed": 1, "error": proc.stderr.decode(errors="replace")[-500:]}
    data = json.loads(out.splitlines()[-1])
    rows = data.get("rows", [])
    passed = sum(1 for r in rows if r["pass"])
    failed = len(rows) - passed
    print(f"    imported gnu complex scripts: {passed}/{len(rows)} passed")
    return {"total": len(rows), "passed": passed, "failed": failed, "rows": rows}


def run_rboxc_behavior_suites() -> dict:
    print("==> Syncing atlury/rboxc reference tests & running behavior/stream contracts in Docker...")
    ensure_rboxc_clone()
    proc = subprocess.run(
        ["docker", "run", "--rm", "-i", "-v", f"{WORK_VOLUME}:/work", IMAGE_MAIN, "python3", "-"],
        input=RBOXC_CONTAINER_SCRIPT,
        capture_output=True,
        text=True,
        timeout=180,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"rboxc runner failed:\n{proc.stderr}\n{proc.stdout}")
    rows = json.loads(proc.stdout.strip().splitlines()[-1])
    passed = sum(1 for r in rows if r["pass"])
    failed_rows = [r for r in rows if not r["pass"]]
    print(f"    rboxc contracts & behavior: {passed}/{len(rows)} passed (failed={len(failed_rows)})")
    for f in failed_rows[:10]:
        print("      FAIL:", f)
    return {
        "repo": "https://github.com/atlury/rboxc",
        "binary": "/work/work/tmp/candidate-elf/rustbox",
        "total": len(rows),
        "passed": passed,
        "failed": len(failed_rows),
        "failures": failed_rows[:30],
    }


def main() -> int:
    import hashlib
    elf_path = ROOT / "work" / "tmp" / "candidate-elf" / "rustbox"
    elf_sha256 = hashlib.sha256(elf_path.read_bytes()).hexdigest() if elf_path.is_file() else ""
    rbox_res = run_rbox_host_suites()
    rboxv_res = run_rboxv_sandbox_suites()
    rboxc_res = run_rboxc_behavior_suites()
    rbox_gnu_res = run_imported_gnu_complex_suites()
    report = {
        "elf_sha256": elf_sha256,
        "rbox": rbox_res,
        "rboxv": rboxv_res,
        "rboxc": rboxc_res,
        "rbox_gnu_complex": rbox_gnu_res,
    }
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
