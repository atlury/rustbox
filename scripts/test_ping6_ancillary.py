#!/usr/bin/env python3
"""Compare real IPv6 loopback echo replies on the bounded GNU Inetutils ping6 ELF."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
import os
from pathlib import Path
import re
import subprocess

from bounded_cmsg_next import checked_oracle
from verify_unused_type_rebase import ROOT, digest, read, write_result


def echo(command, size):
    args = ["-n", "-c", "1", "-s", str(size), "::1"]
    trial = subprocess.run([*command, *args], capture_output=True, timeout=60,
                           env={**os.environ, "LC_ALL": "C", "LANG": "C"})
    stats = b"1 packets transmitted, 1 packets received, 0% packet loss"
    if trial.returncode or trial.stderr or stats not in trial.stdout.splitlines():
        raise ValueError(f"loopback echo failed for {args}: {trial!r}")
    reply = re.search(rb"^(\d+) bytes from ::1: icmp_seq=0 ttl=(\d+)(?: time=[0-9]+\.[0-9]+ ms)?$",
                      trial.stdout, re.MULTILINE)
    if not reply or int(reply[1]) != 8 + size or not 0 < int(reply[2]) <= 255:
        raise ValueError(f"missing ICMPv6 hop-limit or unexpected reply length: {trial.stdout!r}")
    # Wall-clock round-trip samples depend on scheduling. Keep all other bytes,
    # including the fields' presence, the return count and the actual hop limit.
    output = re.sub(rb"(?<= time=)[0-9]+\.[0-9]+(?= ms$)", b"<rtt>", trial.stdout, flags=re.MULTILINE)
    return re.sub(rb"(?<=round-trip min/avg/max/stddev = )(?:[0-9]+\.[0-9]+/){3}[0-9]+\.[0-9]+(?= ms$)",
                  b"<min>/<avg>/<max>/<stddev>", output, flags=re.MULTILINE)


def bounded_modules(row):
    removed = set()
    while row:
        passes = row.get("ffi_passes", {})
        if "bounded-cmsg-next" in passes:
            facts = passes["bounded-cmsg-next"]["facts"]
            checked_oracle(facts)
            surviving = sorted(set(facts["modules"]) - removed)
            if "src/ping/ping6.rs" not in surviving:
                raise ValueError("the public ping6 engine no longer uses its bounded ancillary iterator")
            return facts, surviving
        if "selected_closed_inlines" in row:
            sites = row["selected_closed_inlines"]["dead_sites"]
            removed.update(name for name, helpers in sites.items() if "__cmsg_nxthdr" in helpers)
            row = row["closed_inline_parent"]
        elif passes and set(passes) <= {"shared-leaf-layouts", "shared-socket-layouts", "post-unused-c-types"}:
            row = row.get("ffi_parent")
        else:
            break
    raise ValueError("expected a checked bounded ancillary iterator in the ping6 source history")


def check(folder, output):
    elf = folder / "linked/rustbox"
    comparison = read(folder / "linked/comparison.json")
    manifest = read(folder / "selection.json")
    key, = [k for k in manifest["archives"] if Path(k).name == "libping6_audit.a"]
    item = manifest["archives"][key]
    row = item["pilot"]
    facts, surviving = bounded_modules(row)
    if (not facts["modules"] or comparison["selection_sha256"] != digest(folder / "selection.json")
            or digest(elf) != comparison["candidate"]["sha256"]
            or comparison["candidate"]["archive_sha256"][key] != row["candidate_sha256"]
            or read(ROOT / item["directory"] / "pilot.json") != row
            or digest(ROOT / item["directory"] / Path(key).name) != row["candidate_sha256"]):
        raise ValueError("selected archive, source, link or executable differs from the bounded ping6 trial")
    baseline = read(ROOT / "evidence/inetutils-2.8-oracle.json")["binaries"]
    sizes = (0, 8, 16, 56, 1232)
    actual = {size: echo([elf, "ping6"], size) for size in sizes}
    refs = {}
    for cc in ("gcc", "clang"):
        canonical = Path("/rustbox-inetutils") / ("oracle-" + cc) / "ping/ping6"
        refs[cc] = digest(canonical)
        if refs[cc] != baseline[cc]["ping6"]["sha256"]:
            raise ValueError(f"unexpected canonical GNU ping6 for {cc}")
        for size in sizes:
            if echo([canonical], size) != actual[size]:
                raise ValueError(f"loopback echo differs at payload size {size} with {cc}")
    write_result(output, dict(comparisons=2 * len(sizes), canonical_sha256=refs, executable_sha256=digest(elf),
                              archive_sha256=row["candidate_sha256"], selection_sha256=digest(folder / "selection.json"),
                              candidate_sources_sha256=row["candidate_sources_sha256"], bounded_cmsg=facts, surviving_bounded_modules=surviving,
                              normalized_stdout_sha256={str(s): sha256(actual[s]).hexdigest() for s in sizes},
                              driver_sha256=digest(Path(__file__))))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("qualified", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    check(args.qualified, args.output)
