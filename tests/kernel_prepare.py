# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare a native Linux defconfig and prepare with and without the Rustbox multicall."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import tempfile

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("source", type=Path)
parser.add_argument("rustbox", type=Path)
parser.add_argument("-j", "--jobs", default=4, type=int)
parser.add_argument("--manifest", type=Path, default=Path(__file__).resolve().parents[1] /
                    "specs/applet-security-manifest.json")
args = parser.parse_args()
source = args.source.resolve(strict=True)
binary = args.rustbox.resolve(strict=True)
arch = {"x86_64": "x86_64", "aarch64": "arm64"}[platform.machine()]
names = {a["name"] for a in json.loads(args.manifest.read_text())["applets"]}
advertised = subprocess.check_output(["rustbox", "--list"], executable=binary, text=True).splitlines()
if sorted(advertised) != sorted(names):
    raise ValueError("release applet list differs from the independent manifest")
names.add("ginstall")
env = dict(os.environ, PATH="/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL="C", KBUILD_BUILD_USER="rustbox", KBUILD_BUILD_HOST="kernel")
for name in ("MAKEFLAGS", "KBUILD_OUTPUT", "KCONFIG_CONFIG", "KBUILD_KCONFIG", "CROSS_COMPILE"):
    env.pop(name, None)

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    bindir = root / "bin"
    bindir.mkdir()
    for name in names:
        (bindir / name).symlink_to(binary)
    used = Counter()
    external = Counter()
    for mode in ("reference", "candidate"):
        candidate = mode == "candidate"
        build_env = {**env, "PATH": f"{bindir}:{env['PATH']}"} if candidate else env
        for target in ("defconfig", "prepare"):
            trace = root / f"{mode}-{target}"
            cmd = ["strace", "-ff", "-qq", "-z", "-xx", "-s", "0", "-e", "trace=execve,execveat",
                   "-o", str(trace), "make", "-s", f"-j{args.jobs}", "-C", str(source),
                   f"O={root / mode}", f"ARCH={arch}", "RUSTC=false", target]
            subprocess.run(cmd, env=build_env, check=True)
            stage_used = Counter()
            make_seen = False
            for log in root.glob(f"{trace.name}.*"):
                for line in log.read_text(errors="surrogateescape").splitlines():
                    if not line.startswith(("execve(", "execveat(")):
                        continue
                    match = re.match(r'^execve\("((?:\\x[0-9a-f]{2})+)",', line)
                    if not match or not line.rstrip().endswith("= 0"):
                        raise ValueError(f"unresolved execution in {log}: {line[:160]}")
                    path = Path(os.fsdecode(bytes.fromhex(match[1].replace("\\x", ""))))
                    make_seen |= path.name == "make"
                    if path.name not in names:
                        if candidate:
                            external[str(path)] += 1
                        continue
                    if not path.is_absolute() or not path.exists() or path.samefile(binary) != candidate:
                        raise ValueError(f"{mode} resolved {path.name} to {path}")
                    stage_used[path.name] += 1
            if not make_seen or not stage_used:
                raise ValueError(f"incomplete execution trace for {mode} {target}")
            if candidate:
                used.update(stage_used)

    artifacts = [".config", "include/generated/autoconf.h", "include/generated/asm-offsets.h",
                 "include/generated/utsrelease.h", "include/generated/timeconst.h"]
    for relative in artifacts:
        reference = (root / "reference" / relative).read_bytes()
        if not reference or (root / "candidate" / relative).read_bytes() != reference:
            raise ValueError(f"generated artifact differs: {relative}")
    print(json.dumps({"arch": arch, "artifacts": artifacts, "rustbox_calls": used,
                      "external_calls": external}, sort_keys=True))
