#!/usr/bin/env python3
"""Compare exclusive-option diagnostics and repeated options through both multicall entry paths."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from qualify_projected_archives import checked_executable
from verify_unused_type_rebase import ROOT, digest, read, write_result

APPLET_CASES = {"uuidgen":("03", [("r","t"),("6","7")]), "rename":("05",[("a","l"),("i","o")]),
                "col":("07",[("h","x")]), "column":("11",[("J","x"),("t","x")])}


def check(elf):
    elf = elf.resolve()
    pin_path = ROOT/"evidence/small-batch-canonical-programs.json"
    pins = read(pin_path)
    records = {}
    with TemporaryDirectory() as temp:
        # Running hundreds of processes from a host bind mount repeatedly faults in the ELF.
        # A checked VM-local copy keeps both dispatch paths on the same executable bytes.
        local = Path(temp) / "rustbox"
        shutil.copy2(elf, local)
        if digest(local) != digest(elf):
            raise ValueError("staged util-linux executable differs from the selected ELF")
        for name,(batch,pairs) in APPLET_CASES.items():
            for cc,profile in pins["util-linux-small-"+batch]["compilers"].items():
                build = Path("/rustbox-util-linux")/profile["build"]
                programs = profile["binaries"]
                program = ".libs/"+name if ".libs/"+name in programs else name
                if program not in programs:
                    raise ValueError(f"missing canonical util-linux executable pin: {cc}/{program}")
                for key,sha in programs.items():
                    if key == program or key.startswith(".libs/lib"):
                        if digest(build/key) != sha:
                            raise ValueError(f"canonical util-linux executable or library changed: {cc}/{key}")
                for locale in ("C","C.UTF-8"):
                    env = dict(PATH="/usr/bin:/bin",LC_ALL=locale,HOME=temp,TERM="dumb")
                    ref_env = dict(env,LD_LIBRARY_PATH=str(build/".libs"))
                    def invoke(exe, argv, opts, environ):
                        p = subprocess.run([*argv,*opts],executable=exe,cwd=temp,env=environ,stdin=subprocess.DEVNULL,
                                           capture_output=True,timeout=60)
                        return p.returncode,p.stdout,p.stderr
                    for a,b in pairs:
                        for left,right in ((a,b),(b,a),(a,a),(b,b)):
                            opts = ["-"+left,"-"+right,"--help"]
                            known = invoke(build/program,[name],opts,ref_env)
                            conflict = left != right
                            if ((known[0]!=0) != conflict or (b"cannot be combined" in known[2]) != conflict
                                    or (not conflict and not known[1])):
                                raise ValueError(f"unexpected canonical {name} {opts}: {known[:1]} {known[2][:180]!r}")
                            for mode,argv in (("applet",[name]),("subcommand",["rustbox",name])):
                                observed = invoke(local,argv,opts,env)
                                if observed!=known:
                                    raise ValueError(f"mismatch for {cc}/{locale}/{name} {opts} {mode}: {observed[0]} {observed[2][:160]!r}, expected {known[0]} {known[2][:160]!r}")
                                label=f"{name}/{cc}/{locale}/{mode}/{a}{b}-{left}{right}"
                                records[label]=dict(status=known[0],stdout_sha256=sha256(known[1]).hexdigest(),stderr_sha256=sha256(known[2]).hexdigest())
    expected = 32*sum(len(pairs) for _,pairs in APPLET_CASES.values())
    if len(records)!=expected:
        raise ValueError("incomplete option conflict matrix")
    return dict(comparisons=len(records),cases=records,oracle_manifest_sha256=digest(pin_path),
                driver_sha256=digest(Path(__file__)),binary_sha256=digest(elf))


if __name__ == "__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control",type=Path)
    target=parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--group",type=Path)
    target.add_argument("--control-elf",type=Path)
    parser.add_argument("output",type=Path)
    a=parser.parse_args()
    if a.group:
        elf=a.group/"linked/rustbox"
        selected,_=checked_executable(a.control,a.group/"selection.json",a.group/"verified.json",elf)
        covered=set()
        for entry in selected.values():
            stage=entry["pilot"].get("ffi_passes",{}).get("util-linux-exclusive-options")
            if stage:
                covered.update(Path(m).stem for m in stage["facts"]["modules"])
        if not APPLET_CASES.keys() <= covered:
            raise ValueError("selected executables do not cover the tested option conflicts")
    else:
        elf=a.control_elf
        if digest(elf)!=read(a.control)["binary"]["sha256"]:
            raise ValueError("incorrect control ELF")
    write_result(a.output,check(elf))
