#!/usr/bin/env python3
"""Compare actual colored and plain help for the bounded Coreutils applets on a linked executable."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from cargo_source_parent import compiler_layers
from grouped_small_batches import batch_name
from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, read, write_result, digest

ESCAPE = bytes([27])


def check(control, group):
    elf = (group / "linked/rustbox").resolve()
    inputs, canonical = checked_executable(control, group/"selection.json", group/"verified.json", elf)
    applets = covered_applets(inputs)
    if not applets:
        raise ValueError("no directly matching public applet and bounded formatter module")
    result = compare(elf, applets, checksum=canonical["binary_sha256"])
    return dict(binary_sha256=canonical["binary_sha256"], selection_sha256=canonical["selection_sha256"], **result)


def covered_applets(inputs):
    excluded = set(read(ROOT / "evidence/rustbox-multicall.json")["scope"]["excluded"])
    applets = {}
    for key, entry in inputs.items():
        for layer in compiler_layers(entry["pilot"]):
            stage = layer.get("ffi_passes", {}).get("coreutils-option-bounds")
            if not stage or not stage["facts"]["modules"]:
                continue
            batch = batch_name(key)
            pin = "coreutils-small-01" if batch == "true-false" else batch
            manifest = read(ROOT / "batches" / (pin + ".json"))
            public = ({"true", "false"} if batch == "true-false" else set(manifest["applets"])) - excluded
            for module in stage["facts"]["modules"]:
                applet = Path(module).stem
                if applet in public:
                    if applet in applets:
                        raise ValueError(f"ambiguous applet module for {applet}")
                    applets[applet] = pin
            break
    return applets


def compare(elf, applets, *, checksum=None):
    pins = read(ROOT / "evidence/small-batch-canonical-programs.json")
    comparisons, outputs, oracles = 0, {}, {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        multicall = root / "rustbox"
        shutil.copy2(elf, multicall)
        if digest(multicall) != (checksum or digest(elf)):
            raise ValueError("staged Coreutils executable changed")
        canonical_paths = {}
        for applet, name in sorted(applets.items()):
            path = root / applet
            path.symlink_to(multicall.name)
            for cc, profile in pins[name]["compilers"].items():
                upstream = Path("/rustbox-coreutils") / profile["build"] / "src/coreutils"
                pin = profile["binaries"]["src/coreutils"]
                if upstream not in canonical_paths:
                    canonical_paths[upstream] = digest(upstream)
                if canonical_paths[upstream] != pin or oracles.get(cc, pin) != pin:
                    raise ValueError("canonical Coreutils executable changed")
                oracles[cc] = pin
                for locale in ("C", "C.UTF-8"):
                    for term in (None, "", "dumb", "xterm-256color"):
                        env = dict(PATH="/usr/bin:/bin", LC_ALL=locale, HOME=temp)
                        if term is not None:
                            env["TERM"] = term
                        def invoke(argv, executable=None):
                            return subprocess.run([*argv, "--help"], executable=executable, env=env,
                                                  stdin=subprocess.DEVNULL, capture_output=True, timeout=60)
                        colored = term == "xterm-256color"
                        # Both symlink commands receive the same argv[0] that PATH execution supplies.
                        # Coreutils includes argv[0] in its help even when it contains a directory.
                        for mode, ref, argv, target in (
                            ("subcommand", [upstream, "--coreutils-prog="+applet], [multicall, applet], None),
                            ("applet", [applet], [applet], path),
                        ):
                            base = invoke(ref, upstream if mode == "applet" else None)
                            if base.returncode or base.stderr or (ESCAPE in base.stdout) != colored:
                                raise ValueError(f"unexpected canonical help/markup for {applet}, {locale}, {term!r}")
                            result = invoke(argv, target)
                            if (result.returncode, result.stdout, result.stderr) != (0, base.stdout, b""):
                                raise ValueError(f"help differs for {applet}, {cc}, {locale}, {term!r}, {mode}: "
                                                 f"exit {result.returncode}, stderr {result.stderr[:160]!r}, "
                                                 f"stdout {result.stdout[:160]!r}, canonical {base.stdout[:160]!r}")
                            comparisons += 1
                            tag = f"{mode}/{locale}/" + ("markup" if colored else "plain")
                            outputs.setdefault(applet, {})[tag] = sha256(base.stdout).hexdigest()
    if set(oracles) != {"gcc","clang"} or comparisons != 32 * len(applets):
        raise ValueError("incomplete Coreutils option markup comparison")
    return dict(comparisons=comparisons, canonical_sha256=oracles, help_sha256=outputs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("control", "group", "output"):
        parser.add_argument(field, type=Path)
    args = parser.parse_args()
    write_result(args.output, check(args.control,args.group))
