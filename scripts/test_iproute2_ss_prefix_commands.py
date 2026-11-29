#!/usr/bin/env python3
"""Exercise ss's userspace source/destination prefix matcher on real Linux TCP records."""
# SPDX-License-Identifier: GPL-2.0-only
import argparse
from hashlib import sha256
from ipaddress import ip_address
import json
import os
from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from test_iproute2_prefix_commands import filters


def tcp_record(family, client_address, server_address):
    # Use fixed ports so byte-for-byte observations survive changing TCP inodes.
    client_port, server_port = 15972, 15973
    with socket.socket(family) as server, socket.socket(family) as client:
        for sock in (client, server):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((server_address, server_port))
        server.listen(1)
        client.bind((client_address, client_port))
        client.connect(server.getsockname())
        accepted, _ = server.accept()
        with accepted:
            path = Path("/proc/net/tcp" if family == socket.AF_INET else "/proc/net/tcp6")
            header, *lines = path.read_bytes().splitlines(keepends=True)
            matches = [line for line in lines if line.split()[1].endswith(b":3E64")
                       and line.split()[2].endswith(b":3E65") and line.split()[3] == b"01"]
    if len(matches) != 1:
        raise ValueError("expected exactly one established loopback client record")
    return header + matches[0]


def observe(executable, argv, env):
    run = subprocess.run(argv, executable=executable, env=env, capture_output=True, timeout=30)
    return run.returncode, run.stdout, run.stderr


def check(binary):
    oracles = {cc: Path(f"/rustbox-iproute2/programs-{cc}/ss") for cc in ("gcc", "clang-18")}
    pinned = json.loads((ROOT / "evidence/iproute2-routing-protocol-multicall.json").read_bytes())["canonical"]
    canonical = {cc: digest(path) for cc, path in oracles.items()}
    if any(checksum != pinned[cc]["canonical_sha256"]["ss"] for cc, checksum in canonical.items()):
        raise ValueError("unexpected canonical ss executable")
    profiles = {}
    with TemporaryDirectory() as tmp:
        proc = Path(tmp)
        env = dict(os.environ, LC_ALL="C", TZ="UTC", PROC_NET_TCP=str(proc / "tcp"), PROC_NET_TCP6=str(proc / "tcp6"))
        commands = [(path, ["ss"]) for path in oracles.values()] + [(binary, ["ss"]), (binary, ["rustbox", "ss"])]
        for family, local, remote, lengths, name in [
                (socket.AF_INET, "127.0.0.2", "127.0.0.1", (1, 8, 31, 32), "tcp"),
                (socket.AF_INET6, "::1", "::1", (31, 32, 33, 63, 64, 65, 95, 96, 97, 127, 128), "tcp6")]:
            (proc / name).write_bytes(tcp_record(family, local, remote))
            args = ["-Hnt", "-4" if family == socket.AF_INET else "-6"]
            status, full, err = observe(oracles["gcc"], ["ss", *args], env)
            if status or err or len(full.splitlines()) != 1 or b":15972" not in full or b":15973" not in full:
                raise ValueError(("unexpected established TCP record", status, full, err))
            for field, address in (("src", local), ("dst", remote)):
                rows = []
                for prefix, included in filters(ip_address(address), lengths):
                    expected = (0, full if included else b"", b"")
                    for exe, argv in commands:
                        actual = observe(exe, [*argv, *args, field, prefix], env)
                        if actual != expected:
                            raise ValueError((str(exe), field, prefix, expected, actual))
                    rows.append([prefix, included, sha256(expected[1]).hexdigest()])
                profiles[f"{name}/{field}"] = dict(queries=len(rows), included=sum(r[1] for r in rows),
                    observations_sha256=sha256(json.dumps(rows).encode()).hexdigest())
    return dict(binary_sha256=digest(binary), canonical_sha256=canonical, driver_sha256=digest(Path(__file__)),
                profiles=profiles, comparisons=len(commands) * sum(p["queries"] for p in profiles.values()))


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
                        "-v", "rustbox-iproute2-7.3.0:/rustbox-iproute2:ro", "rustbox-e2fsprogs:2026-11-24",
                        "python3", "-B", "/work/scripts/test_iproute2_ss_prefix_commands.py",
                        "--mounted", Path("/work") / args.binary.resolve().relative_to(ROOT)], check=True)
