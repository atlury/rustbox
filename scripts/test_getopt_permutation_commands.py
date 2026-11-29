#!/usr/bin/env python3
"""Compare interleaved GNU options and operands in both public Rustbox dispatch modes."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import os
from pathlib import Path
from shutil import copy2
import subprocess
import tarfile
from tempfile import TemporaryDirectory

from verify_unused_type_rebase import ROOT, digest, read, write_result

CASES = {
    "tar": [
        ["-tf", "input.tar", "left", "--", "right"],
        ["--list", "right", "-f", "input.tar", "left"],
        ["-tf", "input.tar", "left", "--no-wildcards", "right"],
        ["-tf", "input.tar", "--", "-literal"],
        ["-tf", "input.tar", "left", "--no-such-rustbox-option", "right"],
    ],
    "gawk": [
        ["-f", "args.awk", "left", "-v", "v=3", "right"],
        ["-f", "args.awk", "--", "left", "-v", "v=3"],
        ["-v", "v=1", "-f", "args.awk", "left", "-v", "v=2"],
        ["-f", "args.awk", "left", "--", "-literal", "right"],
    ],
    "dnsdomainname": [
        ["left", "--usage", "right"], ["left", "right", "--version"],
        ["left", "--", "--help"], ["--", "left", "-?"],
        ["left", "--no-such-rustbox-option", "right"],
    ],
}


def compare(elf, checksum):
    if digest(elf) != checksum:
        raise ValueError("unexpected public permutation executable")
    inet = read(ROOT / "evidence/inetutils-2.8-oracle.json")["binaries"]
    awk = read(ROOT / "evidence/gawk-errno-archive.json")["public"]["canonical"]
    tar = read(ROOT / "evidence/tar-1.35-oracle.json")["binaries"]
    records, pins = {}, {}
    with TemporaryDirectory() as tmp:
        stage = Path(tmp)
        binary = stage / "rustbox"
        copy2(elf, binary)
        if digest(binary) != checksum:
            raise ValueError("staged permutation executable differs from the selected input")
        for name in CASES:
            (stage / name).symlink_to(binary.name)
        with tarfile.open(stage / "input.tar", "w") as handle:
            for name in ("left", "right", "-literal"):
                handle.addfile(tarfile.TarInfo(name))
        (stage / "args.awk").write_text('BEGIN { print "v=" v; for(i=1;i<ARGC;i++) print i,ARGV[i]; exit }\n')
        for cc in ("gcc", "clang"):
            oracles = {
                "tar": (ROOT / "work/analysis/tar-1.35/oracle" / (cc + "-root/usr/bin/tar"), tar[cc + "-tar"]["sha256"]),
                "gawk": (Path("/rustbox-gawk") / ("oracle-" + cc) / "gawk", awk[cc]),
                "dnsdomainname": (Path("/rustbox-inetutils") / ("oracle-" + cc) / "src/dnsdomainname",
                                  inet[cc]["dnsdomainname"]["sha256"]),
            }
            for name, (oracle, expected_hash) in oracles.items():
                if digest(oracle) != expected_hash:
                    raise ValueError(f"unexpected {cc} {name} oracle")
                reference = stage / f"{name}-{cc}"
                copy2(oracle, reference)
                if digest(reference) != expected_hash:
                    raise ValueError("staged canonical executable changed")
                pins[f"{cc}/{name}"] = expected_hash
                for posix in (False, True):
                    env = {"LC_ALL": "C", "LANG": "C", "TERM": "dumb", "PATH": os.defpath}
                    if posix:
                        env["POSIXLY_CORRECT"] = "1"
                    def run(path, args):
                        proc = subprocess.run(args, executable=path, cwd=stage, env=env, stdin=subprocess.DEVNULL,
                                              capture_output=True, timeout=45)
                        return proc.returncode, proc.stdout, proc.stderr
                    for index, args in enumerate(CASES[name]):
                        expected = run(reference, [name, *args])
                        for mode, path, argv in (("symlink", stage / name, [name, *args]),
                                                 ("subcommand", binary, ["rustbox", name, *args])):
                            key = f"{cc}/{name}/{int(posix)}/{index}/{mode}"
                            actual = run(path, argv)
                            if actual != expected:
                                raise ValueError(f"GNU permutation difference {key}: {expected!r}, {actual!r}")
                            records[key] = [expected[0], sha256(expected[1]).hexdigest(), sha256(expected[2]).hexdigest()]
    return dict(binary_sha256=checksum, driver_sha256=digest(Path(__file__)), canonical_sha256=pins,
                comparisons=len(records), cases=records)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("checksum")
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    write_result(args.output, compare(args.elf.resolve(), args.checksum))
