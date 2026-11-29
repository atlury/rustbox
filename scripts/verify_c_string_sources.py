#!/usr/bin/env python3
"""Reconstruct exactly the native C strings used in a cold Cargo archive, after existing layout changes."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from contextlib import contextmanager
from contextvars import ContextVar
from functools import lru_cache
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from check_e2fsprogs_dirhash_arrays import source_list_digest


_census_tools = ContextVar("census_tools", default=None)


def scanner_inputs():
    crate = ROOT / "tools/private-inlines"
    paths = [crate / "Cargo.toml", crate / "Cargo.lock", ROOT / "rust-toolchain.toml"]
    paths.extend(sorted((crate / "src").rglob("*.rs")))
    paths.extend(sorted((crate / "examples").glob("*.rs")))
    return {path: digest(path) for path in paths}


@contextmanager
def census_scanners():
    """Use one immutable native executable per scanner throughout a source census."""
    if sys.platform.startswith("linux") or _census_tools.get() is not None:
        yield
        return
    inputs = scanner_inputs()
    tools = {}
    token = _census_tools.set(tools)
    try:
        yield
        if tools and inputs != scanner_inputs():
            raise ValueError("scanner sources changed during the compiler census")
        for path in tools.values():
            if digest(path) != path.parent.name:
                raise ValueError(f"native scanner snapshot changed during the compiler census: {path.name}")
    finally:
        _census_tools.reset(token)


@lru_cache(maxsize=128)
def native_snapshot(built, file_identity):
    # Cargo may unlink its release path during another build. An open file
    # descriptor retains the selected inode while we publish a private copy.
    with built.open("rb") as stream:
        st = os.fstat(stream.fileno())
        if (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != file_identity:
            raise FileNotFoundError("Cargo replaced the tool during selection")
        data = stream.read()
    checksum = sha256(data).hexdigest()
    directory = built.parents[1] / "verified-executables" / checksum
    directory.mkdir(parents=True, exist_ok=True)
    published = directory / built.name
    if not published.exists():
        with TemporaryDirectory(dir=directory) as tmp:
            stage = Path(tmp) / built.name
            stage.write_bytes(data)
            stage.chmod(0o555)
            try:
                os.link(stage, published)
            except FileExistsError:
                pass
    if digest(published) != checksum:
        raise ValueError("published native scanner differs from its Cargo executable")
    return published


def syntax_tool(name="c-string-literals", *, rebuild=False):
    tools = _census_tools.get()
    if tools is not None and not rebuild and name in tools:
        return tools[name]
    example = name == "ctype-value-sites"
    artifact = Path("examples", name) if example else Path(name)
    if not rebuild and sys.platform.startswith("linux"):
        built = ROOT / "work/analysis/private-inlines-linux/release" / artifact
        if built.is_file():
            return built
    target = ROOT / "work/analysis/syntax-tools-native"
    built = target / "release" / artifact
    for attempt in range(3):
        subprocess.run(["cargo", "build", "--locked", "--offline", "--release", "--manifest-path",
                        ROOT / "tools/private-inlines/Cargo.toml", "--example" if example else "--bin", name,
                        "--target-dir", target], check=True, stdout=subprocess.DEVNULL)
        try:
            st = built.stat()
            snapshot = native_snapshot(built, (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
            if tools is not None:
                tools[name] = snapshot
            return snapshot
        except FileNotFoundError:
            if attempt == 2:
                raise


def check_extension(before, after):
    """Both rows are replayed on the same sources. Array-only edits are a subset of full-module edits."""
    fields = ("archive", "cargo_archive", "rustc_archive", "control_sha256", "candidate_sha256",
              "compiler_selected_sources", "parent_sources_sha256", "syntax_tool_sha256", "legacy_compiler")
    if (any(before.get(k) != after.get(k) for k in fields) or before["candidate_sha256"] != before["control_sha256"]
            or before["c_string_literals"] >= after["c_string_literals"]):
        raise ValueError("a C-string extension must add edits on the same compiler inputs and identical archive")
    old_arrays = before.get("static_array_selector_sha256")
    new_arrays = after.get("static_array_selector_sha256")
    if old_arrays and new_arrays and old_arrays != new_arrays:
        raise ValueError("static array selectors differ")
    for module, old_count in before["modules"].items():
        new_count = after["modules"].get(module, 0)
        # A narrow selector preserves a previous full-module selection only
        # when it still covers every eligible cast in that module.
        if new_count < old_count or (not old_arrays and new_arrays and new_count != old_count):
            raise ValueError(f"C-string extension lost earlier edits in {module}")


def replay(sources, read, row, tool, *, lengths=False):
    from build_c_string_literal_pilot import rewrite
    if (source_list_digest(sources) != row["parent_sources_sha256"] or len(sources) != row["compiler_selected_sources"]
            or not row["modules"] or not row["modules"].keys() <= sources.keys()):
        raise ValueError("literal receipt and parent compiler sources differ")
    with TemporaryDirectory() as folder:
        scratch = Path(folder)
        selected = set(sources if lengths else row["modules"])
        if "legacy_compiler" in row:
            selected.add("lib.rs")
        for name in selected:
            path = Path(name)
            if path.is_absolute() or ".." in path.parts or path.suffix != ".rs":
                raise ValueError("invalid literal module in receipt")
            data = read(name)
            if sha256(data).hexdigest() != sources[name]:
                raise ValueError(f"unexpected literal input: {name}")
            dest = scratch / path
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
        if lengths:
            from build_literal_lengths_pilot import rewrite as rewrite_lengths
            replacements, actual = rewrite_lengths(scratch, selected, tool)
            fields = ("modules", "strlen_calls_removed", "raw_pointer_types_removed")
        else:
            array_tool = syntax_tool("static-array-spans") if "static_array_selector_sha256" in row else None
            replacements, actual = rewrite(scratch, selected, tool, row.get("legacy_compiler"), sorted(row["modules"]),
                                           array_tool=array_tool)
            if array_tool is not None and actual["static_array_selector_sha256"] != row["static_array_selector_sha256"]:
                raise ValueError("static-array selector source differs from the build")
            fields = ("modules", "c_string_literals", "raw_pointer_types_removed", "raw_ffi_pointer_extractions")
    # Host and Linux scanner binaries can differ. Require identical generated
    # Rust source for every compiled module, including the untouched modules.
    for k in fields:
        if actual[k] != row[k]:
            raise ValueError(f"literal replay differs for {k}")
    after = {**sources, **{k: sha256(v).hexdigest() for k, v in replacements.items()}}
    if source_list_digest(after) != row["candidate_sources_sha256"]:
        raise ValueError("literal replacements differ from the cold-compiled archive")
    return replacements


def verify(link_path, pilot, *, lengths=False):
    from audit_linked_pointers import measure
    selection = json.loads(link_path.read_bytes())
    row = json.loads((pilot / "pilot.json").read_bytes())
    key = row["archive"]
    archive = Path(key)
    if (selection["source_library_sha256"].get(key) != row["control_sha256"]
            or digest(ROOT / archive) != row["control_sha256"] or digest(pilot / archive.name) != row["candidate_sha256"]):
        raise ValueError("archive selection or candidate binary differs")
    from cargo_source_parent import cargo_origin, row_origin
    origin = cargo_origin(selection, key)
    if row_origin(row) != str(origin):
        raise ValueError("literal receipt selected another Cargo target")
    if not lengths and key in selection.get("native_c_strings", {}):
        selection["native_c_strings"] = {k: v for k, v in selection["native_c_strings"].items() if k != key}
    hashes, data = {}, {}
    def inspect(selected_archive, module, checksum, source):
        if selected_archive != archive or str(module) in hashes:
            raise ValueError("unexpected compiler input")
        hashes[str(module)] = checksum.hex()
        if lengths or str(module) in row["modules"] or ("legacy_compiler" in row and str(module) == "lib.rs"):
            data[str(module)] = source
    measure(selection, inspect_module=inspect, archive_pair=(origin, archive))
    tool = syntax_tool("literal-lengths" if lengths else "c-string-literals")
    replay(hashes, data.__getitem__, row, tool, lengths=lengths)
    description = f"{row['strlen_calls_removed']} constant byte lengths" if lengths else f"{row['c_string_literals']} C literals"
    print(f"Reproduced {description} from {len(hashes)} checked compiler inputs.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("link", type=Path)
    parser.add_argument("pilot", type=Path)
    parser.add_argument("--lengths", action="store_true", help="replay literal byte lengths across every compiler input")
    args = parser.parse_args()
    verify(args.link, args.pilot, lengths=args.lengths)
