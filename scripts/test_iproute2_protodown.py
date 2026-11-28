#!/usr/bin/env python3
"""Compare IPRoute2's 32 protodown reasons, reverse cache and output bytes against both upstream compilers."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from check_cargo_private_inlines import ROOT, digest
from test_iproute2_route_names import SOURCE, capture, run
from test_routing_protocol_pilot import LIBS

TEST = ROOT / "tests/iproute2-protodown"
HELPER = ROOT / "compat/iproute2/protodown_reasons.rs"
UPSTREAM = SOURCE / "lib/rt_names.c"
REFERENCE = "iproute2-protodown-standalone.json"
PUBLIC_REFERENCE = "iproute2-protodown-public-oracles.json"


def public_queries(elf):
    pins = json.loads((ROOT / "evidence/iproute2-routing-protocol-multicall.json").read_bytes())["canonical"]
    compilers = ("gcc", "clang-18")
    oracles = [Path(f"/rustbox-iproute2/programs-{cc}/ip") for cc in compilers]
    if any(digest(path) != pins[cc]["canonical_sha256"]["ip"] for cc, path in zip(compilers, oracles)):
        raise ValueError("canonical ip executable changed")
    outcomes = []
    for reason in ("0", "31", "32", "-1", "0x1e", "dup", b"raw-\xff", "boot", "last", "shadow", "missing"):
        # The invalid on/off argument exercises the parser without submitting a link change.
        args = ["ip", "link", "set", "protodown_reason", reason, "neither"]
        expected = capture(args, executable=oracles[0])
        if not expected[0] or not expected[2] or any(capture(args, executable=exe) != expected for exe in (oracles[1], elf)):
            raise ValueError((reason, "ip protodown parser output or status differs"))
        if ((reason == "0" and b'must be "on" or "off"' not in expected[2])
                or (reason == "32" and b"invalid protodown reason" not in expected[2])):
            raise ValueError((reason, "ip did not reach the expected parser branch"))
        outcomes.append(dict(status=expected[0], stdout_sha256=sha256(expected[1]).hexdigest(),
                             stderr_sha256=sha256(expected[2]).hexdigest()))
    return outcomes


def public_profiles(elf):
    roots = (Path("/etc/iproute2"), Path("/usr/share/iproute2"))
    if not all(root.is_mount() and not list(root.iterdir()) for root in roots):
        raise ValueError("expected empty private IPRoute2 configuration mounts")
    profiles = {}
    for profile in ("empty", "vendor", "local", "malformed", "dangling"):
        configure(profile, *(root / "protodown_reasons.d" for root in roots))
        profiles[profile] = public_queries(elf)
    return dict(binary_sha256=digest(elf), profiles=profiles)


def verify_archive(observed, pilot):
    baseline = json.loads((ROOT / "evidence" / REFERENCE).read_bytes())
    if (observed["archive_sha256"] != pilot["candidate_sha256"] or observed["helper_sha256"] != pilot["protodown_helper_sha256"]
            or observed["driver_sha256"] != digest(TEST / "lookups.c") or observed["helper_sha256"] != digest(HELPER)
            or observed["canonical_sha256"] != digest(UPSTREAM)
            or any(observed[k] != baseline[k] for k in ("profiles", "lookups_per_compiler", "memcheck_runs",
                                                         "canonical_sha256", "driver_sha256", "helper_sha256"))):
        raise ValueError("protodown archive or lookup results differ from the canonical reference")


def configure(profile, local, vendor):
    for root in (local, vendor):
        if root.exists():
            for entry in root.iterdir():
                entry.unlink()
            root.rmdir()
    if profile == "empty":
        return
    vendor.mkdir()
    (vendor / "base.conf").write_bytes(b"1 dup\n2 dup\n31 raw-\xff\n-1 ignored\n33 ignored\n")
    (vendor / "shadow.conf").write_bytes(b"7 shadow\n")
    (vendor / ".hidden.conf").write_bytes(b"6 hidden\n")
    if profile != "vendor":
        local.mkdir()
        (local / "skip.CONF").write_bytes(b"3 upper\n")
        (local / "local.conf").write_bytes(b"1 boot\n7 last\n" + (b"bad line\n9 after\n" if profile == "malformed" else b""))
        if profile == "dangling":
            (local / "shadow.conf").symlink_to("absent")
        else:
            (local / "shadow.conf").write_bytes(b"0 down\n")


def check(archive=None):
    if digest(UPSTREAM) != "c7a7fbcfc2995b82fe50b8afd839311e45126e1d3dc135b732988c158f7ec77e":
        raise ValueError("canonical IPRoute2 configuration implementation changed")
    run("gcc", "-O2", "-Wall", "-Wextra", "-Werror", "-I" + str(SOURCE / "include"), "-c", TEST / "lookups.c", "-o", "driver.o")
    for cc in ("gcc", "clang-18"):
        db = json.loads((ROOT / f"work/analysis/iproute2-7.3.0/oracle/{cc}-compile-commands.json").read_bytes())
        original, = (row["arguments"] for row in db if row["file"].endswith("/lib/rt_names.c"))
        args = original.copy()
        args[args.index("-o") + 1] = "/tmp/" + cc + ".o"
        run(*args, "-ffunction-sections", "-fdata-sections", cwd=SOURCE / "lib")
        run(cc, "-Wl,--gc-sections", "driver.o", cc + ".o", "-o", "oracle-" + cc)
        if cc == "gcc" and not archive:
            args[args.index("-o") + 1] = "/tmp/reader.o"
            args[-1] = str(TEST / "reader.c")
            run(*args, "-I" + str(SOURCE / "lib"), "-Dprotodown_reason_n2a=original_forward",
                "-Dprotodown_reason_a2n=original_reverse", "-ffunction-sections", "-fdata-sections", cwd=SOURCE / "lib")
    if archive:
        run("gcc", "-Wl,--gc-sections", "driver.o", archive, *LIBS, "-o", "candidate")
    else:
        import tomllib
        crate = ROOT / "work/analysis/iproute2-7.3.0/program-translations/ip/ip-final"
        channel = tomllib.loads((crate / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
        run("rustc", "+" + channel, "--edition=2021", "-O", "--crate-type=staticlib", TEST / "standalone.rs", "-o", "candidate.a")
        run("gcc", "-Wl,--gc-sections", "driver.o", "candidate.a", "reader.o", *LIBS, "-o", "candidate")
    roots = (Path("/etc/iproute2"), Path("/usr/share/iproute2"))
    if not all(root.is_mount() and not list(root.iterdir()) for root in roots):
        raise ValueError("expected two empty private IPRoute2 configuration mounts")
    results = {}
    total = 0
    for profile in ("empty", "vendor", "local", "malformed", "dangling"):
        configure(profile, *(p / "protodown_reasons.d" for p in roots))
        sequences = {}
        for first in ("name", "reverse", "numeric"):
            expected = capture(["./oracle-gcc", first])
            codes = expected[1].splitlines()
            n = sum(line.startswith(b"F ") or line.startswith(b"R ") for line in codes)
            if n != 367 + int(first != "name") or expected[0] or bool(expected[2]) != (profile == "malformed"):
                raise ValueError((profile, first, n, expected[0], expected[2]))
            for binary in ("./oracle-clang-18", "./candidate"):
                if capture([binary, first]) != expected:
                    raise ValueError((profile, first, binary, "output bytes, errno or status differ"))
            sequences[first] = dict(lookups=n, stdout_sha256=sha256(expected[1]).hexdigest(),
                                    stderr_sha256=sha256(expected[2]).hexdigest())
            total += n
        run("valgrind", "--quiet", "--leak-check=no", "--error-exitcode=97", "./candidate", "reverse", stdout=subprocess.DEVNULL)
        results[profile] = sequences
    return dict(profiles=results, lookups_per_compiler=total, memcheck_runs=len(results), canonical_sha256=digest(UPSTREAM),
                driver_sha256=digest(TEST / "lookups.c"), helper_sha256=digest(HELPER),
                candidate_sha256=digest(Path("candidate")), archive_sha256=digest(archive) if archive else None)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mounted", action="store_true")
    candidate = parser.add_mutually_exclusive_group()
    candidate.add_argument("--archive", type=Path, help="link this cold engine archive for the candidate")
    candidate.add_argument("--public-elf", type=Path, help="exercise the public ip link parser on this multicall")
    args = parser.parse_args()
    if args.mounted:
        report = public_profiles(args.public_elf) if args.public_elf else check(args.archive)
        print(json.dumps(report, sort_keys=True, indent=2))
    else:
        run("docker", "run", "--rm", "--network", "none", "--platform", "linux/amd64", "--tmpfs", "/etc/iproute2",
            "--tmpfs", "/usr/share/iproute2", "-v", f"{ROOT}:/work:ro", "-v", "rustbox-iproute2-7.3.0:/rustbox-iproute2:ro",
            "-w", "/tmp", "rustbox-e2fsprogs:2026-11-24",
            "python3", "-B", "/work/scripts/test_iproute2_protodown.py", "--mounted",
            *(["--public-elf", Path("/work") / args.public_elf.resolve().relative_to(ROOT)] if args.public_elf else []),
            *(["--archive", Path("/work") / args.archive.resolve().relative_to(ROOT)] if args.archive else []))
