#!/usr/bin/env python3
"""Compare byte-oriented public commands with default and explicit glibc conversion modules."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from verify_unused_type_rebase import digest, write_result


def compare(canonical, rustbox, modules):
    cases = {"uptime": (["empty"], b""), "fold": (["-b", "-w", "3"], b"\xc3\xa9\xc3\xa9"),
             "wc": ([], b" \xa0\xa0\xa0 abcd\n"), "printf": ([b"%Lf\\n", b"'\xc3\xa9"], b"")}
    rows, probes = {}, {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "empty").touch()
        for name, source in (("gnu", canonical), ("static", rustbox)):
            binary = root / ("coreutils" if name == "gnu" else "rustbox")
            shutil.copy2(source, binary)
            if digest(source) != digest(binary):
                raise ValueError("staged locale test executable changed")
            for locale in ("C", "fr_FR", "ja_JP.EUC-JP"):
                for profile in ("default", "explicit"):
                    env = dict(os.environ, LC_ALL=locale, TZ="UTC0")
                    env.pop("GCONV_PATH", None)
                    if profile == "explicit":
                        env["GCONV_PATH"] = str(modules)
                    for applet, (options, stdin) in cases.items():
                        key = "/".join((name, locale, profile, applet))
                        argv = [binary, "--coreutils-prog=" + applet if name == "gnu" else applet, *options]
                        p = subprocess.run(argv, cwd=root, env=env, input=stdin, capture_output=True, timeout=45)
                        out = re.sub(rb"[0-9]+(?:[.,][0-9]+)?", b"#", p.stdout) if applet == "uptime" else p.stdout
                        rows[key] = dict(status=p.returncode, stdout=out.hex(), stderr=p.stderr.hex())
                        if applet == "uptime" and profile == "default":
                            log = root / "opens"
                            trace = subprocess.run(["strace", "-qq", "-s", "512", "-e", "trace=openat", "-o", log, *argv],
                                                   cwd=root, env=env, capture_output=True, timeout=45)
                            if trace.returncode != p.returncode or trace.stderr != p.stderr:
                                raise ValueError("traced command changed its diagnostic")
                            paths = {}
                            for path, status in re.findall(r'openat\([^,]+, "([^"]+)".*?\) = (-?\d+)', log.read_text()):
                                if "/gconv/" in path or path.endswith("/locale-archive"):
                                    paths.setdefault(path, set()).add("opened" if int(status) >= 0 else "failed")
                            probes[key] = {path: sorted(outcomes) for path, outcomes in paths.items()}
    return dict(rows=rows, probes=probes, elf=dict(gnu=digest(canonical), static=digest(rustbox)),
                driver_sha256=digest(Path(__file__)), module_directory=str(modules),
                modules={f: digest(modules / f) for f in ("gconv-modules.cache", "ISO8859-1.so", "EUC-JP.so", "libJIS.so")})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("canonical", "rustbox", "modules", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, compare(args.canonical.resolve(), args.rustbox.resolve(), args.modules.resolve()))
