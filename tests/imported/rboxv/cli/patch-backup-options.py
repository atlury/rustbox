#!/usr/bin/env python3
"""0BSD. GNU patch backup option policy plus corrected no-backup semantics."""
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = Path(sys.argv[1]).resolve()
assert not OUT.exists()
CANDIDATE = os.environ.get(
    "RBOXV_PATCH_CANDIDATE", str(ROOT / ".lake/build/bin/patchCommandProbe"))
BASELINE = os.environ.get(
    "RBOXV_PATCH_BASELINE", str(ROOT / ".tools/patch-follow-symlinks-baseline"))
GNU = os.environ.get(
    "RBOXV_GNU_PATCH", str(ROOT / ".tools/gnu-patch-2.8/build-linux/src/patch"))

PATCH = b"--- f\n+++ f\n@@ -1 +1 @@\n-a\n+b\n"
OPTION_CASES = [
    ("invalid-short-style", ["-V", "x"], {}),
    ("invalid-long-style", ["--version-control=x"], {}),
    ("empty-prefix", ["-B", ""], {}),
    ("empty-long-prefix", ["--prefix="], {}),
    ("empty-basename-prefix", ["-Y", ""], {}),
    ("empty-long-basename-prefix", ["--basename-prefix="], {}),
    ("empty-suffix", ["-z", ""], {}),
    ("empty-long-suffix", ["--suffix="], {}),
    ("deferred-posix", ["--posix", "-V", "x"], {}),
    ("deferred-disabled", ["--no-backup-if-mismatch", "-V", "x"], {}),
    ("patch-environment-invalid", [], {"PATCH_VERSION_CONTROL": "x"}),
    ("version-environment-invalid", [], {"VERSION_CONTROL": "x"}),
    ("patch-environment-precedence", [],
     {"PATCH_VERSION_CONTROL": "existing", "VERSION_CONTROL": "x"}),
]
for value in ["none", "off", "simple", "never", "existing", "nil",
              "numbered", "t", "sim", "ex", "numb"]:
    OPTION_CASES.append(("style-" + value, ["-V", value], {}))


def environment(extra):
    result = dict(os.environ, LC_ALL="C", LANG="C", LANGUAGE="C",
                  LEAN_NUM_THREADS="1")
    for name in ["PATCH_VERSION_CONTROL", "VERSION_CONTROL",
                 "SIMPLE_BACKUP_SUFFIX", "POSIXLY_CORRECT"]:
        result.pop(name, None)
    result.update(extra)
    return result


def invoke(command, args, cwd, data=b"", extra=None):
    result = subprocess.run(["patch", *args], executable=command, cwd=cwd,
                            input=data, env=environment(extra or {}),
                            capture_output=True, timeout=10)
    return {"status": result.returncode, "stdout": result.stdout.hex(),
            "stderr": result.stderr.hex()}


def snapshot(root):
    return {path.name: path.read_bytes().hex() for path in sorted(root.iterdir())
            if path.is_file()}


rows = []
with tempfile.TemporaryDirectory(prefix="patch-backup-options-", dir=ROOT) as td:
    base = Path(td)
    for index, (label, args, extra) in enumerate(OPTION_CASES):
        root = base / f"option-{index}"
        root.mkdir()
        expected = invoke(GNU, args, root, extra=extra)
        baseline = invoke(BASELINE, args, root, extra=extra)
        actual = invoke(CANDIDATE, args, root, extra=extra)
        rows.append({"kind": "option", "label": label, "args": args,
                     "environment": extra, "expected": expected,
                     "baseline": baseline, "actual": actual,
                     "matched": actual == expected,
                     "baseline_matched": baseline == expected})

    behavior = [
        ("simple", "simple", {}, [], "gnu"),
        ("numbered", "numbered", {}, [], "gnu"),
        ("existing-new", "existing", {}, [], "gnu"),
        ("existing-numbered", "existing", {}, ["f.~1~"], "gnu"),
        ("empty-environment-suffix", "simple", {"SIMPLE_BACKUP_SUFFIX": ""}, [], "gnu"),
        ("custom-environment-suffix", "simple", {"SIMPLE_BACKUP_SUFFIX": ".save"}, [], "gnu"),
        ("none-corrected", "none", {}, [], "corrected"),
        ("off-corrected", "off", {}, [], "corrected"),
    ]
    for index, (label, style, extra, prior, oracle) in enumerate(behavior):
        records = {}
        for name, command in [("gnu", GNU), ("baseline", BASELINE),
                              ("candidate", CANDIDATE)]:
            root = base / f"behavior-{index}-{name}"
            root.mkdir()
            (root / "f").write_bytes(b"a\n")
            for filename in prior:
                (root / filename).write_bytes(b"prior\n")
            result = invoke(command, ["-f", "-b", "-V", style, "f"],
                            root, PATCH, extra)
            records[name] = {**result, "files": snapshot(root)}
        if oracle == "gnu":
            matched = records["candidate"] == records["gnu"]
            corrected = False
        else:
            expected_files = {"f": b"b\n".hex()}
            matched = (records["candidate"]["status"] == 0 and
                       records["candidate"]["stderr"] == "" and
                       records["candidate"]["files"] == expected_files)
            corrected = matched and records["candidate"] != records["gnu"]
        rows.append({"kind": "behavior", "label": label, "style": style,
                     "environment": extra, "oracle": oracle, **records,
                     "matched": matched, "corrected_upstream": corrected})

counts = {
    "cases": len(rows),
    "matched": sum(row["matched"] for row in rows),
    "gnu_exact": sum(row["matched"] and row.get("oracle", "gnu") == "gnu"
                     for row in rows),
    "corrected_upstream": sum(row.get("corrected_upstream", False) for row in rows),
    "baseline_matched_options": sum(row.get("baseline_matched", False) for row in rows),
}
artifacts = {name: hashlib.sha256(Path(path).read_bytes()).hexdigest()
             for name, path in [("candidate", CANDIDATE),
                                ("baseline", BASELINE), ("gnu", GNU)]}
OUT.write_text(json.dumps({"schema": 1, "counts": counts, "rows": rows,
    "artifacts": artifacts,
    "correction": "none/off suppress backups; GNU patch 2.8 passes no_backups to backupfile_internal despite that routine's explicit prohibition."},
    separators=(",", ":")) + "\n")
print(counts)
for row in rows:
    if not row["matched"]:
        print("FAIL", row["label"])
assert counts["matched"] == counts["cases"]
assert counts["corrected_upstream"] == 2
