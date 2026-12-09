# SPDX-License-Identifier: GPL-3.0-or-later
"""Check sparse online and offline masks at the sysroot's highest CPU ID."""

from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as root:
    cpu = Path(root, "sys/devices/system/cpu")
    cpu.mkdir(parents=True)
    for highest in range(255, 260):
        (cpu / "kernel_max").write_text(f"{highest}\n")
        for file in ("possible", "present"):
            (cpu / file).write_text(f"0,64,{highest}\n")
        for online, offline in [(highest, 64), (64, highest)]:
            (cpu / "online").write_text(f"0,{online}\n")
            result = subprocess.run([binary, "lscpu", "-s", root, "-x"],
                                    check=True, capture_output=True, text=True)
            assert not result.stderr, result.stderr
            rows = dict(line.split(":", 1) for line in result.stdout.splitlines())
            assert int(rows["On-line CPU(s) mask"], 16) == (1 << online) | 1
            assert int(rows["Off-line CPU(s) mask"], 16) == 1 << offline
