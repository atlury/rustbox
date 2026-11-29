#!/usr/bin/env python3
"""Compare CRC checksums and ACL-preserving copies against pinned GNU Coreutils binaries."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
import json
import os
from pathlib import Path
from shutil import copy2
import subprocess
import sys
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))
from verify_unused_type_rebase import ROOT, digest, read, write_result


def run(command, cwd, data=b""):
    p = subprocess.run(command, cwd=cwd, env=dict(os.environ, LC_ALL="C", TZ="UTC"),
                       input=data, capture_output=True, check=True)
    return p.stdout, p.stderr


def exercise(command, root, setfacl):
    crc = {}
    samples = [b"", b"123456789", bytes(range(256)), bytes(range(256)) * 257]
    for name in ("crc", "crc32b"):
        for i, payload in enumerate(samples):
            out, err = run([*command("cksum"), "-a", name], root, payload)
            if not out or err:
                raise ValueError("missing checksum or unexpected diagnostic")
            crc[f"{name}/{i}"] = out.hex()
    src = root / "source"
    src.write_bytes(bytes(range(256)))
    run([setfacl, "-m", "u:12345:r--", "source"], root)
    acl = os.getxattr(src, "system.posix_acl_access")
    if not acl:
        raise ValueError("canonical fixture lacks an extended ACL")
    copies = {}
    for flag in ("-p", "--preserve=mode"):
        out, err = run([*command("cp"), flag, "source", "copy"], root)
        dest = root / "copy"
        if (out or err or os.getxattr(dest, "system.posix_acl_access") != acl
                or dest.stat().st_mode != src.stat().st_mode or dest.read_bytes() != src.read_bytes()):
            raise ValueError("Coreutils copy lost its ACL, mode or payload")
        copies[flag] = dict(acl=acl.hex(), mode=dest.stat().st_mode, payload_sha256=digest(dest))
        dest.unlink()
    return dict(crc=crc, copies=copies)


def compare(elf):
    elf = elf.resolve()
    checksum = digest(elf)
    canonical = read(ROOT / "evidence/small-batch-canonical-programs.json")["coreutils-small-10"]["compilers"]
    acl = read(ROOT / "evidence/acl-2.4.0-oracle.json")["binaries"]["setfacl"]
    results = {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        local = root / "rustbox"
        copy2(elf, local)
        if digest(local) != checksum:
            raise ValueError("staged multicall differs")
        for cc in ("gcc", "clang"):
            core = Path("/rustbox-coreutils") / canonical[cc]["build"] / "src/coreutils"
            setter = ROOT / "work/analysis/acl-2.4.0/oracle" / ("setfacl-" + cc)
            if digest(core) != canonical[cc]["binaries"]["src/coreutils"] or digest(setter) != acl[cc]["sha256"]:
                raise ValueError("unexpected GNU Coreutils or ACL fixture binary")
            local_setter = root / ("setfacl-" + cc)
            copy2(setter, local_setter)
            if digest(local_setter) != acl[cc]["sha256"]:
                raise ValueError("staged canonical ACL tool differs")
            original = root / cc
            original.mkdir()
            oracle = exercise(lambda n: [core, "--coreutils-prog=" + n], original, local_setter)
            for mode in ("subcommand", "argv0"):
                cwd = root / (cc + "-" + mode)
                cwd.mkdir()
                for name in ("rustbox", "cp", "cksum"):
                    (cwd / name).symlink_to(local)
                cmd = (lambda n: [cwd / n]) if mode == "argv0" else (lambda n: [cwd / "rustbox", n])
                if exercise(cmd, cwd, local_setter) != oracle:
                    raise ValueError(f"CRC or ACL comparisons differ for {cc}/{mode}")
            results[cc] = dict(canonical_sha256=digest(core), setfacl_sha256=digest(setter), results=oracle)
    if digest(elf) != checksum:
        raise ValueError("multicall changed during the checksum or ACL comparisons")
    return dict(binary_sha256=checksum, comparisons=40, profiles=results)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("elf", type=Path)
    cli.add_argument("output", type=Path)
    args = cli.parse_args()
    write_result(args.output, compare(args.elf))
