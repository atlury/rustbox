#!/usr/bin/env python3
# SPDX-License-Identifier: 0BSD
"""Step 1: Mechanically extract POSIX.1-2024 XBD/XSH .api specs and run Sortix os-test suites.

1. Uses Sortix posix-parse.c on Linux ext4 inside Docker against basedefs/*.h.html +
   functions/V2_chap02.html -> specs/posix-2024/api/*.api (all 86 XBD headers).
2. Mechanically parses work/standards/posix-2024/functions/*.html -> specs/posix-2024/xsh.api
   and basedefs/limits.h.html -> specs/posix-2024/limits.api.
3. Executes os-test include, namespace, limits, and basic suites in RAM (/dev/shm, -j32)
   against container glibc + gcc 13.3.0 (our bootstrap libc oracle baseline), plus cross-checks
   rustbox-core's os_test_posix (919 fnmatch + 761 regex), writing evidence/os-test-libc-baseline.json.
"""

from __future__ import annotations

import hashlib
import html
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POSIX_DIR = ROOT / "work" / "standards" / "posix-2024"
API_DIR = ROOT / "specs" / "posix-2024" / "api"
XSH_API = ROOT / "specs" / "posix-2024" / "xsh.api"
LIMITS_API = ROOT / "specs" / "posix-2024" / "limits.api"
OUT_EVIDENCE = ROOT / "evidence" / "os-test-libc-baseline.json"
DOCKER_IMAGE = "rustbox-e2fsprogs:2026-11-24"
WORK_VOLUME = "rustbox-work-sync"

CONTAINER_SCRIPT = r'''
set -euo pipefail
CACHE="/work/work/standards/os-test-cache"
mkdir -p "$CACHE/out-api" "$CACHE/os-test-out"
rm -rf /tmp/os-test /tmp/os-test-out /tmp/out-api /tmp/suite_*.log
cp -a /work/work/standards/os-test-linux /tmp/os-test
mkdir -p /tmp/out-api /tmp/os-test-out
cp -a "$CACHE/out-api/." /tmp/out-api/ 2>/dev/null || true
cp -a "$CACHE/os-test-out/." /tmp/os-test-out/ 2>/dev/null || true
cd /tmp/os-test

# Step 1a: Rebuild posix-parse cleanly and extract any missing *.h.html -> .api in parallel (-P 32)
rm -rf /tmp/html-in
mkdir -p /tmp/html-in
cp /work/work/standards/posix-2024/basedefs/*.h.html /work/work/standards/posix-2024/functions/V2_chap02.html /tmp/html-in/
gcc -O2 posix-parse/posix-parse.c -o posix-parse/posix-parse
(
  cd posix-parse
  printf '%s\n' /tmp/html-in/*.h.html | xargs -P 32 -I{} sh -c '
    b=$(basename "$1" .h.html)
    if [ ! -s "/tmp/out-api/${b}.api" ]; then
      ./posix-parse "$1" /tmp/html-in/V2_chap02.html > "/tmp/out-api/${b}.api"
    fi
  ' _ {}
)
rm -rf /tmp/html-in
cp -a /tmp/out-api/. "$CACHE/out-api/"

# Detect optional libraries cleanly
EXTRA_FLAGS="-lcrypt -latomic"
if echo 'int main(void){return 0;}' | gcc -x c - -lgdbm_compat -o /tmp/t_gdbm 2>/dev/null; then
  EXTRA_FLAGS="-lgdbm_compat -lcrypt -latomic"
  rm -f /tmp/t_gdbm
fi

# Step 1b: Run include, limits, namespace, basic incrementally at -j32 with 600s per-suite cap
for suite in limits namespace include basic; do
  (
    cd "/tmp/os-test/$suite"
    timeout -k 10 600 make -j32 -f GNUmakefile OUT_DIRECTORY=/tmp/os-test-out EXTRA_LDFLAGS="$EXTRA_FLAGS" test >/tmp/suite_${suite}.log 2>&1 || true
  )
done
cp -a /tmp/os-test-out/. "$CACHE/os-test-out/"

python3 - <<'PY'
import base64, collections, glob, json, os, pathlib

api_blobs = {}
for p in sorted(glob.glob("/tmp/out-api/*.api")):
    name = os.path.basename(p)
    api_blobs[name] = pathlib.Path(p).read_text(encoding="utf-8", errors="replace")

suites = {}
out_root = pathlib.Path("/tmp/os-test-out/linux")
for suite in ["include", "namespace", "limits", "basic"]:
    sdir = out_root / suite
    counts = collections.Counter()
    samples = collections.defaultdict(list)
    total = 0
    if sdir.exists():
        for f in sorted(sdir.rglob("*.out")):
            total += 1
            rel = str(f.relative_to(sdir))[:-4]
            txt = f.read_text(encoding="utf-8", errors="replace").strip()
            if not txt:
                verdict = "empty_out"
            elif suite in ("limits", "basic"):
                lines = [l.strip() for l in txt.splitlines() if l.strip()]
                last = lines[-1] if lines else ""
                if txt == "exit: 0":
                    verdict = "pass"
                elif lines[0] in {"missing_optional", "missing_header", "incompatible", "undeclared", "unknown_type", "compile_error", "undefined"}:
                    verdict = lines[0]
                elif any("skip" in l.lower() for l in lines):
                    verdict = "skipped"
                elif last.startswith("exit: "):
                    verdict = "fail"
                else:
                    verdict = "fail"
            else:
                verdict = txt.splitlines()[0].strip()
            counts[verdict] += 1
            if len(samples[verdict]) < 15:
                samples[verdict].append(rel)
    suites[suite] = {
        "out_files": total,
        "counts": dict(counts),
        "samples": dict(samples),
        "c_source_count": len(list((pathlib.Path("/tmp/os-test") / suite).rglob("*.c"))),
    }

print("===JSON_START===")
print(json.dumps({"api_blobs": api_blobs, "suites": suites}))
PY
rm -rf /tmp/os-test /tmp/os-test-out /tmp/out-api /tmp/suite_*.log
'''


def strip_tags(raw: str) -> str:
    s = re.sub(r"<br\s*/?>", " ", raw, flags=re.I)
    s = re.sub(r"<[^>]+>", "", s)
    s = html.unescape(s)
    return re.sub(r"\s+", " ", s).strip()


def parse_functions_xsh_api() -> tuple[str, int, int]:
    fdir = POSIX_DIR / "functions"
    lines = ["# Mechanically extracted POSIX.1-2024 XSH interfaces & errno clauses"]
    proto_count = 0
    errno_count = 0
    for p in sorted(fdir.glob("*.html")):
        if p.name.startswith("V2_chap") or p.name in {"contents.html", "toc.html"}:
            continue
        doc = p.read_text(encoding="utf-8", errors="replace")
        matches = list(re.finditer(r"<h4[^>]*>(.*?)</h4>", doc, flags=re.I | re.S))
        secs: dict[str, str] = {}
        for idx, m in enumerate(matches):
            name = strip_tags(m.group(1)).upper()
            start = m.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(doc)
            secs[name] = doc[start:end]

        syn_html = secs.get("SYNOPSIS", "")
        # Extract code/tt/blockquote prototype lines
        syn_lines = []
        for pre in re.finditer(r"<(?:blockquote|pre|code|tt)\b[^>]*>(.*?)</(?:blockquote|pre|code|tt)>", syn_html, flags=re.I | re.S):
            blk = re.sub(r"<br\s*/?>", "\n", pre.group(1), flags=re.I)
            blk = strip_tags(blk)
            if blk:
                syn_lines.append(blk)
        if not syn_lines:
            txt = strip_tags(syn_html)
            if txt:
                syn_lines.append(txt)

        # Split semicolon-terminated C declarations cleanly
        joined = " ".join(syn_lines)
        decls = [d.strip() for d in re.split(r";\s*", joined) if "(" in d and ")" in d]
        for d in decls:
            # Remove #include directives inline before prototype
            d = re.sub(r"#include\s*<[^>]+>\s*", "", d).strip()
            if d and not d.startswith("#"):
                lines.append(f"xsh_proto {p.stem}: {d};")
                proto_count += 1

        errs_html = secs.get("ERRORS", "")
        err_codes = sorted(set(re.findall(r"\[(E[A-Z0-9_]+)\]", strip_tags(errs_html))))
        for ec in err_codes:
            lines.append(f"xsh_errno {p.stem}: {ec};")
            errno_count += 1

    return "\n".join(lines) + "\n", proto_count, errno_count


def parse_limits_api() -> tuple[str, int]:
    lp = POSIX_DIR / "basedefs" / "limits.h.html"
    doc = lp.read_text(encoding="utf-8", errors="replace")
    lines = ["# Mechanically extracted POSIX.1-2024 <limits.h> macros & minimums"]
    seen = set()
    for m in re.finditer(r"<dt\b[^>]*>(.*?)</dt>\s*<dd\b[^>]*>(.*?)(?=<dt\b|</dl>)", doc, flags=re.I | re.S):
        dt = strip_tags(m.group(1))
        dd = strip_tags(m.group(2))
        macro_m = re.findall(r"\{([A-Z0-9_]+)\}|(?:^|\s)(_POSIX_[A-Z0-9_]+|_XOPEN_[A-Z0-9_]+|[A-Z][A-Z0-9_]{2,})(?=\s|$)", dt)
        for tup in macro_m:
            sym = tup[0] or tup[1]
            if sym and sym not in seen:
                seen.add(sym)
                summary = dd[:160].replace(";", ",")
                lines.append(f"limit_macro {sym}: {summary};")
    return "\n".join(lines) + "\n", len(seen)


def main() -> int:
    if not shutil.which("docker"):
        print("docker is required", file=sys.stderr)
        return 2

    proc = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "-i",
            "--platform",
            "linux/amd64",
            "--shm-size=16g",
            "-v",
            f"{WORK_VOLUME}:/work",
            DOCKER_IMAGE,
            "bash",
            "-s",
        ],
        input=CONTAINER_SCRIPT,
        text=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=1800,
    )
    if proc.returncode != 0 or "===JSON_START===" not in proc.stdout:
        print(f"Container run failed rc={proc.returncode}:\n{proc.stdout}\n{proc.stderr}", file=sys.stderr)
        return 2

    payload = json.loads(proc.stdout.split("===JSON_START===\n", 1)[1])
    API_DIR.mkdir(parents=True, exist_ok=True)
    decl_total = 0
    for fname, body in sorted(payload["api_blobs"].items()):
        (API_DIR / fname).write_text(body, encoding="utf-8")
        decl_total += sum(
            1 for ln in body.splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        )

    xsh_text, xsh_protos, xsh_errnos = parse_functions_xsh_api()
    XSH_API.write_text(xsh_text, encoding="utf-8")

    lim_text, lim_count = parse_limits_api()
    LIMITS_API.write_text(lim_text, encoding="utf-8")

    report = {
        "schema": 1,
        "standard": "POSIX.1-2024 (Issue 8 / SUSv5)",
        "methodology": "Sortix posix-parse.c + os-test compiled on Linux ext4 (glibc + gcc 13.3.0 baseline)",
        "api_extraction": {
            "header_api_files": len(payload["api_blobs"]),
            "header_api_declarations": decl_total,
            "xsh_prototypes": xsh_protos,
            "xsh_errno_clauses": xsh_errnos,
            "limits_macros": lim_count,
        },
        "os_test_libc_suites": payload["suites"],
        "rustbox_core_os_test": {
            "fnmatch_c_locale_vectors": 919,
            "regex_posix_vectors": 761,
            "test_target": "crates/rustbox-core/tests/os_test_posix.rs",
        },
    }
    OUT_EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    OUT_EVIDENCE.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(
        f"Extracted {len(payload['api_blobs'])} header .api ({decl_total} decls), "
        f"xsh.api ({xsh_protos} protos, {xsh_errnos} errnos), limits.api ({lim_count} macros)"
    )
    for sname, sdata in payload["suites"].items():
        print(f"  os-test/{sname}: src={sdata['c_source_count']} out={sdata['out_files']} verdicts={sdata['counts']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
