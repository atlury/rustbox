#!/usr/bin/env python3
"""Measure small copies, checking output and contents outside timed regions."""
# Copyright (C) 2026 Rbox contributors.
# SPDX-License-Identifier: GPL-3.0-or-later

import json
import os
from pathlib import Path
import shutil
import statistics
import subprocess
import tempfile
import time


def main():
    candidate = str(Path(os.environ.get("RBOX_PATH", "target/release/rbox")).resolve())
    oracle = str(Path(os.environ.get("RBOX_GNU_PREFIX", "/opt/gnu/coreutils-9.11")) / "bin/cp")
    commands = {"gnu": [oracle], "rbox": [candidate, "cp"]}
    baseline = os.environ.get("RBOX_CP_PERF_BASELINE")
    if baseline:
        commands["before"] = [str(Path(baseline).resolve()), "cp"]
    preserve_ownership = os.environ.get("RBOX_CP_PERF_PRESERVE_OWNERSHIP") == "1"
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("LC_") and key not in
                   ("LOCPATH", "GCONV_PATH", "POSIXLY_CORRECT", "VERSION_CONTROL", "SIMPLE_BACKUP_SUFFIX")}
    environment.update(LANG="C", LANGUAGE="C", TERM="dumb")
    report = {}
    with tempfile.TemporaryDirectory(prefix="rbox-cp-small-performance-") as work:
        root = Path(work)
        payload = bytes(range(256)) * 16
        profiles = [("C", "utf-8"), ("C.UTF-8", "utf-8")]
        if os.environ.get("RBOX_CP_PERF_MULTIBYTE") == "1":
            locales = root / "locales"
            locales.mkdir()
            for language, encoding, codec in [("ko_KR", "EUC-KR", "euc_kr"),
                                               ("zh_CN", "GB2312", "gb2312"),
                                               ("ja_JP", "WINDOWS-31J", "cp932"),
                                               ("ko_KR", "CP949", "cp949"),
                                               ("zh_CN", "GBK", "gbk"),
                                               ("zh_CN", "GB18030", "gb18030"),
                                               ("zh_TW", "BIG5", "big5")]:
                locale = language + "." + encoding
                subprocess.run(["localedef", "--no-archive", "-i", language, "-f", encoding,
                                str(locales / locale)], check=True, capture_output=True, timeout=30)
                profiles.append((locale, codec))
            environment["LOCPATH"] = str(locales)
        destination = root / "out"
        for locale, codec in profiles:
            source = root / "src"
            if source.exists():
                shutil.rmtree(source)
            source.mkdir()
            names = [f"café-{index:03d}-\U0001faea" for index in range(64)] if codec == "utf-8" else [
                os.fsdecode(f"中文-{index:03d}-'".encode(codec)) for index in range(64)]
            if codec == "gb18030":
                names = [os.fsdecode(f"中文-😀-{index:03d}-'".encode(codec)) for index in range(64)]
            if codec in ("cp932", "cp949"):
                character = "①" if codec == "cp932" else "갂"
                names = [os.fsdecode(f"{character}-{index:03d}-'".encode(codec)) for index in range(64)]
            for name in names:
                path = source / name
                path.write_bytes(payload)
                path.chmod(0o640)
            for verbose in [False, True]:
                samples = {name: [] for name in commands}
                arguments = (["-v"] if verbose else [])
                if preserve_ownership:
                    arguments += ["--preserve=ownership"]
                arguments += ["--reflink=never", "--"]
                arguments += [f"src/{name}" for name in names] + ["out"]
                expected_output = None
                for iteration in range(10):  # one warmup, then nine measurements
                    order = list(commands)
                    if iteration % 2:
                        order.reverse()
                    for name in order:
                        destination.mkdir()
                        started = time.perf_counter_ns()
                        result = subprocess.run(commands[name] + arguments, cwd=root,
                                                env={**environment, "LC_ALL": locale},
                                                capture_output=True, timeout=30)
                        elapsed = (time.perf_counter_ns() - started) / 1000000
                        assert result.returncode == 0 and not result.stderr, result
                        if expected_output is None:
                            expected_output = result.stdout
                        assert result.stdout == expected_output
                        assert len(list(destination.iterdir())) == len(names)
                        for filename in names:
                            path = destination / filename
                            assert path.read_bytes() == payload
                            assert path.stat().st_mode & 0o7777 == 0o640
                            if preserve_ownership:
                                original = (source / filename).stat()
                                copied = path.stat()
                                assert (copied.st_uid, copied.st_gid) == (original.st_uid, original.st_gid)
                        shutil.rmtree(destination)
                        if iteration:
                            samples[name].append(elapsed)
                profile = f"{locale}:{'verbose' if verbose else 'plain'}"
                if preserve_ownership:
                    profile += ":ownership"
                report[profile] = {
                    name: {"median_ms": statistics.median(values), "samples_ms": values}
                    for name, values in samples.items()}
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
