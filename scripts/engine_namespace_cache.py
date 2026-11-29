"""Reuse binutils output for the same engine, input bytes, mapper, and Linux image."""
# SPDX-License-Identifier: GPL-3.0-or-later
from contextlib import ExitStack
import fcntl
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import shutil
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import ROOT, digest

MOUNT = Path("/rustbox-engine-namespaces")
VOLUME = "rustbox-engine-namespaces-v1"
IMAGE_ENV = "RUSTBOX_ENGINE_NAMESPACE_IMAGE"


def cached_engines(namespace, family, libraries, stage, programs, checksums, root, image_id):
    if family not in ("iproute2", "e2fsprogs") or not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("engine namespace cache requires a known family and immutable Linux image")
    # Both production mappers isolate each named engine independently.
    driver = digest(ROOT / "scripts/link_rustbox_multicall.py")
    cache = root / family
    cache.mkdir(parents=True, exist_ok=True)
    slots, inputs, locations = {}, {}, {}
    for name in programs:
        filename = libraries[name].name
        if not re.fullmatch(r"[A-Za-z0-9_]+", name) or filename != f"lib{name}_audit.a":
            raise ValueError(f"unrecognized {family} archive slot: {filename}")
        inputs[name] = dict(family=family, engine=name, file=filename, input_sha256=checksums[name],
                            binutils_image=image_id, mapper_sha256=driver)
        key = sha256(json.dumps(inputs[name], sort_keys=True).encode()).hexdigest()
        slots[name] = cache / key
        locations[name] = Path("src") / (".rustbox-" + family) / name / filename

    with ExitStack() as locks:
        # All writers lock the same keys in the same order. Waiting builds use
        # the winner's checked archive without running nm and objcopy again.
        for target in sorted(slots.values()):
            lock = locks.enter_context(target.with_suffix(".lock").open("a"))
            fcntl.flock(lock, fcntl.LOCK_EX)
        outputs, symbols, missing = {}, {}, []
        for name, slot in slots.items():
            if not slot.exists():
                missing.append(name)
                continue
            record = json.loads((slot / "receipt.json").read_bytes())
            output = slot / libraries[name].name
            if (record["inputs"] != inputs[name] or digest(output) != record["output_sha256"]
                    or record["symbols"] != sorted(set(record["symbols"]))):
                raise ValueError(f"cached namespace differs for {family}/{name}")
            target = stage / locations[name]
            target.parent.mkdir(parents=True, exist_ok=True)
            target.symlink_to(output.resolve(strict=True))
            outputs[name], symbols[name] = target, record["symbols"]

        if missing:
            fresh, names = namespace(libraries, stage, programs=missing)
            if fresh.keys() != set(missing) or names.keys() != set(missing):
                raise ValueError("binutils returned different engine slots")
            for name in missing:
                source = fresh[name]
                if source.relative_to(stage) != locations[name] or names[name] != sorted(set(names[name])):
                    raise ValueError(f"unexpected namespace output for {name}")
                with TemporaryDirectory(dir=cache) as tmp:
                    entry = Path(tmp) / "entry"
                    entry.mkdir()
                    archive = entry / libraries[name].name
                    shutil.copyfile(source, archive)
                    output_sha = digest(source)
                    if digest(archive) != output_sha:
                        raise ValueError("namespace archive changed while copying")
                    record = dict(inputs=inputs[name], output_sha256=output_sha, symbols=names[name])
                    (entry / "receipt.json").write_text(json.dumps(record, sort_keys=True) + "\n")
                    entry.rename(slots[name])
                outputs[name], symbols[name] = source, names[name]
        return outputs, symbols


def link_evidence(stage, changed, routing, e2fs):
    """Record the mapped archive bytes consumed by the candidate linker."""
    if not os.environ.get(IMAGE_ENV):
        return {}
    outputs = {}
    for family, engines in (("iproute2", routing), ("e2fsprogs", e2fs)):
        for engine in engines:
            slot = Path("src") / (".rustbox-" + family) / engine / f"lib{engine}_audit.a"
            obj = stage / slot
            if obj not in changed:
                raise ValueError(f"missing selected engine namespace output for {engine}")
            outputs[str(slot)] = dict(sha256=digest(obj), cached=obj.resolve().is_relative_to(MOUNT))
    return {"engine_namespaces": outputs}
