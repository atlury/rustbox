# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise Linux entropy success, retry, device fallback and failure through mktemp."""

import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    trace = root / "trace"

    def run(cmd, fault=None):
        args = ["strace", "-qq", "-o", trace, "-e", "trace=getrandom,openat"]
        if fault:
            args += ["-e", "inject=getrandom:" + fault]
        result = subprocess.run([*args, *cmd], capture_output=True, timeout=15)
        return result, trace.read_text()

    template = str(root / "name-XXXXXXXXXXXXX")
    def check_file(fault=None):
        result, calls = run([binary, "mktemp", template], fault)
        assert (result.returncode, result.stderr) == (0, b""), result.stderr
        os.unlink(result.stdout.removesuffix(b"\n"))
        assert re.search(r"getrandom\(.*?, 13, 0\)", calls), calls
        return calls

    calls = check_file()
    # The hosted runtime can request entropy before the applet.
    requests = [line for line in calls.splitlines() if line.startswith("getrandom(")]
    index = next(i for i, line in enumerate(requests, 1) if re.search(r", 13, 0\)\s+= 13", line))
    calls = check_file(f"error=EINTR:when={index}")
    assert re.search(r", 13, 0\)\s+= -1 EINTR", calls), calls
    assert re.search(r", 13, 0\)\s+= 13", calls), calls
    assert '"/dev/urandom"' in check_file("error=ENOSYS")

    if os.geteuid() == 0:
        jail = root / "jail"
        jail.mkdir()
        shutil.copy2(binary, jail / "rustbox")
        (jail / "dev").mkdir()
        (jail / "out").mkdir()
        enter = [shutil.which("chroot"), jail, "/rustbox"]
        for fake_device in (False, True):
            if fake_device:
                (jail / "dev/urandom").write_bytes(bytes(64))
            for args in [["mktemp", "-d", "/out/tmp.XXXXXX"], ["mktemp", "/out/tmp.XXXXXX"],
                         ["mktemp", "-u", "/out/tmp.XXXXXX"], ["uuidgen", "-r"]]:
                result, calls = run([*enter, *args], "error=ENOSYS")
                assert result.returncode == 1 and result.stderr and not result.stdout, (args, result)
                assert '"/dev/urandom"' in calls and "INJECTED" in calls, calls
                assert list((jail / "out").iterdir()) == []
    else:
        print("Skipped device isolation checks (require root)", file=sys.stderr)
