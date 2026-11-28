#!/usr/bin/env python3
"""Compare actual colored and plain help for the bounded Coreutils applets on a linked executable."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from grouped_small_batches import batch_name
from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, read, write_result, digest

ESCAPE = bytes([27])


def check(control, group):
    elf = (group / "linked/rustbox").resolve()
    inputs, canonical = checked_executable(control, group/"selection.json", group/"verified.json", elf)
    applets = {}
    for key, entry in inputs.items():
        stage = entry["pilot"].get("ffi_passes", {}).get("coreutils-option-bounds")
        if not stage:
            continue
        name = batch_name(key)
        # This qualification requires the command's own compiled formatter.
        manifest = read(ROOT/"batches"/(name+".json"))
        for module in stage["facts"]["modules"]:
            applet = Path(module).stem
            if applet in manifest["applets"]:
                if applet in applets:
                    raise ValueError(f"ambiguous applet module for {applet}")
                applets[applet] = name
    if not applets:
        raise ValueError("no directly matching applet and bounded formatter module")
    result = compare(elf, applets)
    return dict(binary_sha256=canonical["binary_sha256"], selection_sha256=canonical["selection_sha256"], **result)


def compare(elf, applets):
    pins = read(ROOT / "evidence/small-batch-canonical-programs.json")
    comparisons, outputs, oracles = 0, {}, {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        for applet, name in sorted(applets.items()):
            path = root / applet
            path.symlink_to(elf)
            for cc, profile in pins[name]["compilers"].items():
                upstream = Path("/rustbox-coreutils") / profile["build"] / "src/coreutils"
                pin = profile["binaries"]["src/coreutils"]
                if oracles.get(cc) != pin and digest(upstream) != pin:
                    raise ValueError("canonical Coreutils executable changed")
                oracles[cc] = pin
                for locale in ("C", "C.UTF-8"):
                    for term in (None, "", "dumb", "xterm-256color"):
                        env = dict(PATH="/usr/bin:/bin", LC_ALL=locale, HOME=temp)
                        if term is not None:
                            env["TERM"] = term
                        def invoke(argv):
                            return subprocess.run([*argv, "--help"], env=env, stdin=subprocess.DEVNULL,
                                                  capture_output=True, timeout=60)
                        base = invoke([upstream, "--coreutils-prog="+applet])
                        colored = term == "xterm-256color"
                        if base.returncode != 0 or base.stderr or (ESCAPE in base.stdout) != colored:
                            raise ValueError(f"unexpected canonical help/markup for {applet}, {locale}, {term!r}")
                        for cmd in ([elf, applet], [path]):
                            result = invoke(cmd)
                            if (result.returncode, result.stdout, result.stderr) != (0, base.stdout, b""):
                                raise ValueError(f"help differs for {applet}, {cc}, {locale}, {term!r}, {cmd[0].name}")
                            comparisons += 1
                        outputs.setdefault(applet, {})[locale + ("/markup" if colored else "/plain")] = sha256(base.stdout).hexdigest()
    if set(oracles) != {"gcc","clang"} or comparisons != 32 * len(applets):
        raise ValueError("incomplete Coreutils option markup comparison")
    return dict(comparisons=comparisons, canonical_sha256=oracles, help_sha256=outputs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("control", "group", "output"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    write_result(args.output, check(args.control,args.group))
