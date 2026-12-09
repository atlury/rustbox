# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise lscpu's public table formats with a sparse CPU topology."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as root:
    cpu = Path(root, "sys/devices/system/cpu")
    cpu.mkdir(parents=True)
    for name, value in {"possible": "0,64", "present": "0,64", "online": "0"}.items():
        (cpu / name).write_text(value + "\n")
    proc = Path(root, "proc")
    proc.mkdir()
    (proc / "cpuinfo").write_text("processor : 0\ncpu MHz : 1800.5\n\n"
                                   "processor : 64\ncpu MHz : unreported\n")
    for cpu_id, cache_id in [(0, 8), (64, 9)]:
        cache = cpu / f"cpu{cpu_id}/cache/index0"
        cache.mkdir(parents=True)
        fields = {"level": 1, "type": "Data", "id": cache_id, "size": "32K",
                  "shared_cpu_map": format(1 << cpu_id, "x")}
        for name, value in fields.items():
            (cache / name).write_text(f"{value}\n")

    def output(*opts):
        result = subprocess.run([binary, "lscpu", "-s", root, *opts],
                                check=True, text=True, capture_output=True)
        assert not result.stderr, result.stderr
        return result.stdout

    caches = json.loads(output("-J", "-B", "--caches=NAME,ALL-SIZE,WAYS"))["caches"]
    assert caches == [{"name": "L1d", "all-size": "65536", "ways": None}], caches
    cpus = json.loads(output("-J", "--extended=CPU,CACHE,ONLINE,MHZ"))["cpus"]
    assert cpus == [{"cpu": 0, "l1d": "8", "online": True, "mhz": "1800.5000"},
                    {"cpu": 64, "l1d": "9", "online": False, "mhz": "-"}], cpus
    assert output("--raw", "--extended=CPU,CACHE") == "CPU L1d\n0 8\n64 9\n"
    (proc / "cpuinfo").write_text("processor : 0\ncpu MHz : 1800.5\n\n"
                                   "processor : 64\ncpu MHz : 2400\n")
    cpus = json.loads(output("-J", "--extended=MHZ"))["cpus"]
    assert cpus == [{"mhz": 1800.5}, {"mhz": 2400.0}], cpus
