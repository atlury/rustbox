"""Relink one qualified Cargo archive in isolation against the saved complete Linux link command."""
# SPDX-License-Identifier: GPL-3.0-or-later
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest
from multicall_elf_linkage import inspect as elf_linkage

COMMAND_SHA = "411fb9679311197f0273b170625142d2fa40e9016b74ba6255e2c4fe02f7183e"


def qualified_inputs(release, pilot, qualified, namespace):
    row = json.loads((pilot / "pilot.json").read_bytes())
    key = Path(row["archive"])
    if (any(qualified.get(k) != value for k, value in row.items())
            or release["source_library_sha256"].get(str(key)) != row["control_sha256"]):
        raise ValueError("expected a qualified archive for the selected parent")
    residue_dir = Path(*key.parts[:3]) / "hybrid-artifacts/c-residue"
    inputs = release["source_library_sha256"]
    residues = sorted(ROOT / name for name in inputs if Path(name).parent == residue_dir and Path(name).suffix == ".o")
    if set(residues) != set((ROOT / residue_dir).glob("*.o")) or any(
        inputs[str(p.relative_to(ROOT))] != digest(p) for p in residues
    ):
        raise ValueError("package C linkage inputs differ from the specified parent")

    def prepare(name, stage):
        is_parent = name == "parent"
        path = ROOT / key if is_parent else pilot / key.name
        expected = row["control_sha256" if is_parent else "candidate_sha256"]
        if digest(path) != expected:
            raise ValueError(f"unexpected {name} archive")
        archive, objs = namespace(path, residues, release, stage)
        return [archive, *objs], {archive}, {"archive_sha256": expected}

    return prepare


def preview(parent, log, pilot, output, qualified, namespace, exercise):
    parent_bytes = parent.read_bytes()
    prepare = qualified_inputs(json.loads(parent_bytes), pilot, qualified, namespace)
    preview_link(parent, parent_bytes, log, output, prepare, exercise)


def linker_arguments(log):
    raw = [shlex.split(s) for s in log.read_text().splitlines() if s.startswith("clang-18 -DSINGLE_BINARY")]
    if len(raw) != 1 or sha256(json.dumps(raw[0], separators=(",", ":")).encode()).hexdigest() != COMMAND_SHA:
        raise ValueError("unrecognized final Linux link command")
    return raw[0]


def engine_mapper(namespace, *, installed=None, capture=None, family=None):
    """Map changed engines and check exact input/output bytes before reusing a control."""
    control = {}

    def prepare(which, libraries, stage):
        if which == "parent":
            control.clear()
            if capture is not None:
                capture.clear()
        checksums = {name: digest(path) for name, path in libraries.items()}
        outputs, symbols, rebuild = {}, {}, []
        for name, source in libraries.items():
            key = (checksums[name], source.name)
            if name in control and control[name][0] == key:
                _, mapped, relative, checksum, names = control[name]
                if digest(mapped) != checksum:
                    raise ValueError(f"verified namespace archive changed for {name}")
                target = stage / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                if mapped.is_symlink():
                    target.symlink_to(mapped.resolve(strict=True))
                else:
                    target.hardlink_to(mapped)
                outputs[name], symbols[name] = target, names
            elif which == "parent" and installed and (cached := installed(name, source, checksums[name])):
                relative, original, names = cached
                target = stage / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.symlink_to(original.resolve(strict=True))
                outputs[name], symbols[name] = target, names
            else:
                rebuild.append(name)
        from engine_namespace_cache import IMAGE_ENV, MOUNT, cached_engines
        image = os.environ.get(IMAGE_ENV)
        if which == "candidate" and family and image and rebuild:
            fresh, fresh_symbols = cached_engines(namespace, family, libraries, stage, rebuild, checksums, MOUNT, image)
        else:
            fresh, fresh_symbols = namespace(libraries, stage, programs=rebuild)
        if fresh.keys() != set(rebuild) or fresh_symbols.keys() != set(rebuild):
            raise ValueError("binutils returned a different set of engine archives")
        outputs.update(fresh)
        symbols.update(fresh_symbols)
        if which == "parent":
            for name, mapped in outputs.items():
                checksum = digest(mapped)
                control[name] = ((checksums[name], libraries[name].name), mapped, mapped.relative_to(stage), checksum, symbols[name])
                if capture is not None:
                    capture[name] = dict(input_sha256=checksums[name], linked_archive_sha256=checksum, symbols=len(symbols[name]))
        return {name: outputs[name] for name in libraries}, symbols

    return prepare


def retain_link_map(source, target):
    """Keep the GNU linker map beside its ELF in the same atomic result directory."""
    checksum = sha256()
    with source.open("rb") as src, target.open("xb") as dst:
        with gzip.GzipFile(filename="", mode="wb", fileobj=dst, mtime=0, compresslevel=1) as zipped:
            while chunk := src.read(1024 * 1024):
                checksum.update(chunk)
                zipped.write(chunk)
    return dict(sha256=checksum.hexdigest(), gzip_sha256=digest(target))


def staged_arguments(arguments, build, name, stage, objects, changed, direct_archives, repeated_build_inputs):
    occurrences = dict(direct_archives) if isinstance(direct_archives, dict) else dict.fromkeys(direct_archives, 1)
    for key, count in (repeated_build_inputs or {}).items():
        if key in occurrences or count < 2:
            raise ValueError("invalid repeated build-tree linker input")
        occurrences[key] = count
    if not changed or not changed <= set(objects) or len(objects) != len(set(objects)):
        raise ValueError("expected distinct linker inputs and candidate archives")
    cmd = [str(build / "lib/.rustbox-libcoreutils.a") if x == "lib/libcoreutils.a" else x for x in arguments]
    for obj in objects:
        relative = obj.relative_to(stage)
        old = (ROOT if relative in direct_archives else build) / relative
        if cmd.count(str(old)) != occurrences.get(relative, 1) or ((name == "parent" or obj not in changed) and digest(obj) != digest(old)):
            raise ValueError(f"unexpected previous linker input {obj.name}")
        cmd = [str(obj) if arg == str(old) else arg for arg in cmd]
    return cmd


def preview_link(parent, parent_bytes, log, output, prepare, exercise, *, direct_archives=(),
                 repeated_build_inputs=None, keep_candidate_map=False):
    """Replay the full linker command with explicitly selected inputs and compare the complete control ELF."""
    release = json.loads(parent_bytes)
    if output.exists():
        raise ValueError("expected a new multicall comparison directory")
    arguments = linker_arguments(log)
    build = Path("/rustbox-coreutils/canonical-clang-no-security-compdb")
    if digest(build / "src/rustbox") != release["binary"]["sha256"]:
        raise ValueError("installed ELF differs from the specified parent")
    checks = {}
    with TemporaryDirectory() as scratch, TemporaryDirectory(dir=output.parent) as workspace:
        result = Path(workspace) / "result"
        result.mkdir()
        for name in ("parent", "candidate"):
            stage = Path(scratch) / name
            objects, changed, metadata = prepare(name, stage)
            cmd = staged_arguments(arguments, build, name, stage, objects, changed,
                                   direct_archives, repeated_build_inputs)
            elf = stage / "rustbox"
            cmd[cmd.index("-o") + 1] = str(elf)
            cmd[cmd.index("-Wl,-Map=src/rustbox.map")] = "-Wl,-Map=" + str(stage / "link.map")
            subprocess.run(cmd, cwd=build, check=True)
            if name == "parent" and digest(elf) != release["binary"]["sha256"]:
                raise ValueError("isolated control did not reproduce the entire linked executable")
            stripped = stage / "stripped"
            subprocess.run(["strip", "--strip-all", "-o", stripped, elf], check=True)
            checks[name] = dict(bytes=elf.stat().st_size, sha256=digest(elf), stripped_bytes=stripped.stat().st_size,
                                stripped_sha256=digest(stripped), **metadata)
            if name == "candidate":
                checks["candidate_runtime_linkage"] = elf_linkage(elf)
                checks.update(exercise(elf, stage))
                shutil.copy2(elf, result / "rustbox")
                if keep_candidate_map:
                    checks["candidate_link_map"] = retain_link_map(stage / "link.map", result / "link.map.gz")
        if parent.read_bytes() != parent_bytes:
            raise ValueError("source release changed during the comparison")
        checks.update(parent_link_report_sha256=sha256(parent_bytes).hexdigest(), linker_command_sha256=COMMAND_SHA)
        (result / "comparison.json").write_text(json.dumps(checks, indent=2, sort_keys=True) + "\n")
        result.rename(output)
