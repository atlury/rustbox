#!/usr/bin/env python3
"""Exercise the public ip address prefix filter on loopback, with both multicall dispatch modes."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from hashlib import sha256
from ipaddress import ip_address, ip_network
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest

CASES = {
    "127.0.0.1": (0, 1, 7, 8, 9, 15, 16, 17, 23, 24, 25, 31, 32),
    "::1": (0, 1, 7, 8, 9, 31, 32, 33, 63, 64, 65, 95, 96, 97, 120, 127, 128),
}


def filters(address, lengths):
    for bits in lengths:
        variants = [int(address)]
        if bits:
            variants.extend(int(address) ^ (1 << (address.max_prefixlen - bit)) for bit in (1, bits))
        for value in dict.fromkeys(variants):
            network = ip_network((type(address)(value), bits), strict=False)
            yield str(network), address in network


def invoke(exe, argv):
    run = subprocess.run(argv, executable=exe, capture_output=True, env=dict(os.environ, LC_ALL="C", TZ="UTC"),
                         timeout=30, check=False)
    return run.returncode, run.stdout, run.stderr


def check(binary):
    oracles = {cc: Path("/rustbox-iproute2/programs-" + cc) / "ip" for cc in ("gcc", "clang-18")}
    pinned = json.loads((ROOT / "evidence/iproute2-routing-protocol-multicall.json").read_bytes())["canonical"]
    canonical = {cc: digest(path) for cc, path in oracles.items()}
    if any(canonical[cc] != pinned[cc]["canonical_sha256"]["ip"] for cc in oracles):
        raise ValueError("unexpected canonical ip executable")
    profiles = {}
    with TemporaryDirectory() as temp:
        elf = Path(temp) / "rustbox"
        shutil.copyfile(binary, elf)
        elf.chmod(0o755)
        checksum = digest(elf)
        alias = elf.with_name("ip")
        alias.symlink_to(elf)
        for text, lengths in CASES.items():
            address = ip_address(text)
            args = ["-" + str(address.version), "-o", "address", "show", "dev", "lo"]
            status, full, err = invoke(oracles["gcc"], ["ip", *args])
            if status or err or len(full.splitlines()) != 1 or (text + "/").encode() not in full:
                raise ValueError(f"expected the isolated container's loopback address {text}")
            counts = {"included": 0, "excluded": 0}
            observations = []
            for prefix, included in filters(address, lengths):
                query = [*args, "to", prefix]
                expected = (0, full if included else b"", b"")
                commands = [(exe, ["ip", *query]) for exe in oracles.values()]
                commands.extend([(alias, ["ip", *query]), (elf, ["rustbox", "ip", *query])])
                for exe, argv in commands:
                    actual = invoke(exe, argv)
                    if actual != expected:
                        raise ValueError((str(exe), argv, expected, actual))
                counts["included" if included else "excluded"] += 1
                observations.append([prefix, included, sha256(expected[1]).hexdigest()])
            profiles[text] = dict(**counts, observations_sha256=sha256(json.dumps(observations).encode()).hexdigest())
    return dict(binary_sha256=checksum, canonical_sha256=canonical, driver_sha256=digest(Path(__file__)),
                profiles=profiles, comparisons=4 * sum(p["included"] + p["excluded"] for p in profiles.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("binary", type=Path)
    cli.add_argument("--mounted", action="store_true")
    args = cli.parse_args()
    if args.mounted:
        print(json.dumps(check(args.binary), sort_keys=True, indent=2))
    else:
        subprocess.run(["docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none",
                        "-v", f"{ROOT}:/work:ro", "--tmpfs", "/work/.git:ro",
                        "-v", "rustbox-iproute2-7.3.0:/rustbox-iproute2:ro",
                        "rustbox-e2fsprogs:2026-11-24", "python3", "-B",
                        "/work/scripts/test_iproute2_prefix_commands.py", "--mounted",
                        Path("/work") / args.binary.resolve().relative_to(ROOT)], check=True)
