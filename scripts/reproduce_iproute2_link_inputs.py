#!/usr/bin/env python3
"""Reconstruct every IPRoute2 namespace and replay the complete pinned multicall link."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from grouped_inetutils_control import BUILD
from link_rustbox_multicall import IPROUTE2_PROGRAMS, namespace_iproute2_programs
from preview_cargo_multicall import COMMAND_SHA, linker_arguments
from verify_unused_type_rebase import read, write_result


def members(path):
    data = path.read_bytes()
    if not data.startswith(b"!<arch>\n"):
        raise ValueError("expected a full GNU archive")
    result, names, pos = [], b"", 8
    while pos < len(data):
        header = data[pos:pos+60]
        size = int(header[48:58])
        start, end = pos+60, pos+60+size
        if header[58:60] != b"`\n" or end+size%2 > len(data):
            raise ValueError("invalid archive header or member length")
        name = header[:16].strip()
        if name == b"//":
            names = data[start:end]
        elif name.startswith(b"/") and name[1:].isdigit():
            i = int(name[1:])
            stop = names.index(b"/\n",i)
            name = names[i:stop]
        result.append((name, header, data[end:end+size%2], sha256(data[start:end]).hexdigest()))
        pos = end+size%2
    return result


def unused_std_members(installed, fresh, executable_map):
    a, b = members(installed), members(fresh)
    if len(a) != len(b):
        raise ValueError("control archive member count changed")
    changed = {}
    for old, new in zip(a,b):
        name = old[0]
        if old[:3] != new[:3]:
            raise ValueError("control archive headers, names or order changed")
        if old[3] == new[3]:
            continue
        if (not name.startswith(b"std-") or not name.endswith(b".rcgu.o") or name.decode() in changed
                or (fresh.name.encode()+b"("+name+b")") in executable_map):
            raise ValueError(f"changed control member is outside the unused Rust standard library: {name!r}")
        changed[name.decode()] = dict(installed_sha256=old[3], rebuilt_sha256=new[3])
    if not changed:
        raise ValueError("mismatched archive without a localized difference")
    return changed


def reproduce(control, link_log, control_map, output):
    release = read(control)
    elf = BUILD/"src/rustbox"
    if digest(elf) != release["binary"]["sha256"]:
        raise ValueError("installed control executable differs from the release")
    expected_map = read(ROOT/"evidence/private-engine-export-candidates-600252.json")
    if digest(control_map) != expected_map["map_sha256"] or expected_map["elf_sha256"] != digest(elf):
        raise ValueError("expected the original recorded linker map")
    original_map = control_map.read_bytes()
    arguments = linker_arguments(link_log)
    libs = {}
    for name in IPROUTE2_PROGRAMS:
        key, = [k for k in release["source_library_sha256"] if Path(k).parts[2]=="iproute2-7.3.0" and Path(k).name==f"lib{name}_audit.a"]
        libs[name] = ROOT/key
        if digest(libs[name]) != release["source_library_sha256"][key]:
            raise ValueError(f"pinned {name} archive differs")
    with TemporaryDirectory() as temp, TemporaryDirectory(dir=output.parent) as stage:
        work = Path(temp)
        save = Path(stage)/"checked"
        save.mkdir()
        mapped, symbols = namespace_iproute2_programs(libs,work)
        if symbols != release["iproute2_namespaced_symbols"]:
            raise ValueError("different private symbols in the routing engine rebuild")
        slots, changed = {}, {}
        cmd = [str(BUILD/"lib/.rustbox-libcoreutils.a") if a=="lib/libcoreutils.a" else a for a in arguments]
        for name, path in mapped.items():
            relative = path.relative_to(work)
            installed = BUILD/relative
            if cmd.count(str(installed)) != 1:
                raise ValueError(f"unexpected linker slot for {name}")
            sha, physical = digest(path), digest(installed)
            slots[name] = dict(input_sha256=digest(libs[name]),linked_archive_sha256=sha,symbols=len(symbols[name]))
            # Rebuild the link from all 18 freshly produced namespaces.
            cmd[cmd.index(str(installed))] = str(path)
            if sha != physical:
                changes = unused_std_members(installed,path,original_map)
                changed[name] = dict(installed_sha256=physical, rebuilt_sha256=sha, members=changes, slot=str(relative))
                shutil.copyfile(path,save/path.name)
        linked, link_map = work/"rustbox", work/"replayed.map"
        cmd[cmd.index("-o")+1] = str(linked)
        cmd[cmd.index("-Wl,-Map=src/rustbox.map")] = "-Wl,-Map=" + str(link_map)
        subprocess.run(cmd,cwd=BUILD,check=True)
        if digest(linked) != digest(elf):
            raise ValueError("independent reconstruction did not reproduce the entire control executable")
        replayed = link_map.read_bytes()
        for name,row in changed.items():
            for member in row["members"]:
                if mapped[name].name.encode()+b"("+member.encode()+b")" in replayed:
                    raise ValueError("replayed executable selected a differing member")
        write_result(save/"proof.json", dict(compiler_control_sha256=digest(control), binary_sha256=digest(linked),
                     linker_command_sha256=COMMAND_SHA, original_map_sha256=digest(control_map),
                     checked_link_map_sha256=digest(link_map), engines={"iproute2":slots}, reconstructed=changed))
        save.rename(output)


def restore(control, reference, output):
    """Materialize just the recorded replacements in a fresh checkout."""
    release = read(control)
    proof = read(reference)
    if (proof["compiler_control_sha256"] != digest(control) or proof["linker_command_sha256"] != COMMAND_SHA
            or proof["binary_sha256"] != release["binary"]["sha256"] or digest(BUILD/"src/rustbox") != proof["binary_sha256"]):
        raise ValueError("archive replacement belongs to another link")
    with TemporaryDirectory() as temp, TemporaryDirectory(dir=output.parent) as dest:
        root = Path(temp)
        ready = Path(dest)/"checked"
        ready.mkdir()
        for name,row in proof["reconstructed"].items():
            slot = Path("src/.rustbox-iproute2") / name / f"lib{name}_audit.a"
            key, = [k for k in release["source_library_sha256"] if Path(k).parts[2]=="iproute2-7.3.0" and Path(k).name==slot.name]
            source = ROOT/key
            pin = proof["engines"]["iproute2"][name]
            if (name not in IPROUTE2_PROGRAMS or row["slot"]!=str(slot) or digest(BUILD/slot)!=row["installed_sha256"]
                    or not digest(source)==release["source_library_sha256"][key]==pin["input_sha256"]):
                raise ValueError(f"wrong control inputs for {name}")
            mapped, symbols = namespace_iproute2_programs({name:source},root,programs=[name])
            if (symbols[name]!=release["iproute2_namespaced_symbols"][name]
                    or not digest(mapped[name])==row["rebuilt_sha256"]==pin["linked_archive_sha256"]):
                raise ValueError(f"could not reproduce the verified linker input for {name}")
            shutil.copyfile(mapped[name],ready/slot.name)
        ready.rename(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control",type=Path)
    parser.add_argument("paths",nargs="+",type=Path,help="link log, control map and output, or just an output with --restore")
    parser.add_argument("--restore",type=Path,help="rebuild only the recorded replacement inputs")
    args = parser.parse_args()
    if args.restore and len(args.paths)==1:
        restore(args.control,args.restore,args.paths[0])
    elif not args.restore and len(args.paths)==3:
        reproduce(args.control,*args.paths)
    else:
        parser.error("supply a link log, map and output, or an output and --restore")
