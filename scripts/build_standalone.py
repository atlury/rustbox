#!/usr/bin/env python3
"""Build static Linux executables by working engine. Arguments select whole engines."""
import argparse
import errno
import hashlib
import filecmp
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-musl"
# These modules share their engine even across distinct manifest canonical names.
SHARED = {module: module for module in ("acl_tools", "net_fetch", "true_false", "xz_cmd")}
SHARED.update({"b2sum": "cksum", "chgrp": "chown_common", "chown": "chown_common",
               "cp": "copy_reg_stream", "mv": "copy_reg_stream"})


def engine_groups(rows, aliases):
    groups = {}
    for row in rows:
        engine = SHARED.get(row["module"], row["canonical"])
        key = engine, row["privilege"]
        groups.setdefault(key, []).append(row["name"])
    for alias, target in aliases.items():
        next(g for g in groups.values() if target in g).append(alias)
    return list(groups.values())


def static_elf(path):
    with path.open("rb") as f:
        hdr = f.read(64)
        if hdr[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<HH", hdr, 16) != (2, 62):
            raise ValueError(f"{path} is not an x86-64 Linux executable")
        f.seek(struct.unpack_from("<Q", hdr, 32)[0])
        size, count = struct.unpack_from("<HH", hdr, 54)
        types = [struct.unpack_from("<I", f.read(size))[0] for _ in range(count)]
        if 1 not in types or 2 in types or 3 in types:
            raise ValueError(f"{path} needs a static ELF without PT_DYNAMIC or PT_INTERP")


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("applets", nargs="*")
    cli.add_argument("--output", type=Path, default=ROOT / "target/engines")
    opts = cli.parse_args()
    manifest_data = json.loads((ROOT / "specs/applet-security-manifest.json").read_text())
    rows, aliases = manifest_data["applets"], manifest_data["dispatch_aliases"]
    wanted = set(opts.applets)
    unknown = wanted.difference(aliases, (row["name"] for row in rows))
    if unknown:
        cli.error(f"unknown applets: {sorted(unknown)}")
    groups = [g for g in engine_groups(rows, aliases) if not wanted or wanted.intersection(g)]
    opts.output.mkdir(parents=True, exist_ok=True)
    build = ROOT / "target/engine-build"
    build.mkdir(parents=True, exist_ok=True)
    # Generate thin Cargo targets only in the build tree.
    with tempfile.TemporaryDirectory(dir=build) as tmp, tempfile.TemporaryDirectory(dir=opts.output) as stage:
        project = Path(tmp)
        manifest = ['[workspace]', '[package]', 'name = "rustbox-engines"', 'version = "0.1.0"',
                    'edition = "2024"', '[dependencies]']
        for package, features in [("rustbox-sys", ["freestanding"]), ("rustbox-applets", ["profile-rustbox-target", "standalone"])]:
            path = json.dumps(str(ROOT / "crates" / package))
            manifest.append(f'{package} = {{ path = {path}, default-features = false, features = {json.dumps(features)} }}')
        profile = (ROOT / "Cargo.toml").read_text().split("[profile.release]\n", 1)[1].split("\n[", 1)[0]
        manifest += ["[profile.release]", profile]
        startup = json.dumps(str(ROOT / "crates/rustbox-multicall-abi/src/startup.rs"))
        for group in groups:
            target = "engine_" + group[0].encode().hex()
            manifest += ["[[bin]]", f'name = "{target}"', f'path = "{target}.rs"']
            def entry(name):
                if name in aliases:
                    return f'NativeApplet {{ name: {json.dumps(name)}, ..standalone_entry({json.dumps(aliases[name])}) }}'
                return f'standalone_entry({json.dumps(name)})'
            entries = ", ".join(map(entry, group))
            (project / f"{target}.rs").write_text(
                f'#![no_std]\n#![no_main]\nextern crate alloc;\n#[path = {startup}] mod startup;\n'
                'use alloc::vec::Vec;\nuse rustbox_applets::{standalone_entry, NativeApplet};\n'
                f'const ENTRIES: &[NativeApplet] = &[{entries}];\n'
                'fn run(raw: &[Vec<u8>], sys: &mut dyn rustbox_sys::Sys) -> i32 {\n'
                '    rustbox_applets::run_standalone(ENTRIES, raw, sys)\n}\n')
        (project / "Cargo.toml").write_text("\n".join(manifest) + "\n")
        env = os.environ.copy()
        rustc = env.get("RUSTC", "rustc")
        libdir = subprocess.check_output([rustc, "--print", "target-libdir"], text=True).strip()
        if sys.platform == "darwin":
            toolchain_lib = str(Path(libdir).parents[2])
            env["DYLD_LIBRARY_PATH"] = os.pathsep.join(filter(None, [toolchain_lib, env.get("DYLD_LIBRARY_PATH")]))
        env.setdefault("CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER", str(Path(libdir).parent / "bin/rust-lld"))
        flags = "-D warnings -C relocation-model=static -C linker-flavor=ld.lld -C link-self-contained=no -C link-arg=-static"
        env["RUSTFLAGS"] = (env.get("RUSTFLAGS", "") + " " + flags).strip()
        # Cargo's --out-dir is unstable. Keep binaries in this caller's target directory
        # so a concurrent build cannot replace an artifact between build and publication.
        artifacts = project / "target"
        subprocess.run(["cargo", "build", "--offline", "--release", "--target", TARGET,
                        "--target-dir", artifacts, "--manifest-path", project / "Cargo.toml"], cwd=ROOT, env=env, check=True)
        identity = hashlib.sha256()
        for group in groups:
            binary = artifacts / TARGET / "release" / ("engine_" + group[0].encode().hex())
            static_elf(binary)
            identity.update(json.dumps(group).encode() + hashlib.sha256(binary.read_bytes()).digest())
            first = Path(stage) / group[0]
            shutil.copyfile(binary, first)
            first.chmod(0o755)
            for alias in group[1:]:
                os.link(first, Path(stage) / alias)
        release = opts.output / identity.hexdigest()
        os.chmod(stage, 0o755)
        try:
            os.rename(stage, release)
        except OSError as error:
            if error.errno not in (errno.EEXIST, errno.ENOTEMPTY):
                raise
            expected = {name for group in groups for name in group}
            if release.is_symlink() or {p.name for p in release.iterdir()} != expected:
                raise ValueError(f"unexpected files in {release}")
            for group in groups:
                first = release / group[0]
                if not filecmp.cmp(first, Path(stage) / group[0], shallow=False):
                    raise ValueError(f"existing binary differs: {first}")
                for name in group:
                    path = release / name
                    if path.is_symlink() or not path.samefile(first) or path.stat().st_mode & 0o7777 != 0o755:
                        raise ValueError(f"invalid installed name: {path}")
        print(f"{sum(map(len, groups))} commands, {len(groups)} static executables in {release}")


if __name__ == "__main__":
    main()
