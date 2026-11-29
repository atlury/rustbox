"""Substitute the checked E2fsprogs directory-record walker in compiler-selected modules."""
# SPDX-License-Identifier: LGPL-2.0-only
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_cargo_private_inlines import digest
from prune_private_inlines import POINTER
from test_e2fs_dirent_tail import ABI, HELPER, SOURCE, SOURCE_SHA256
from verify_c_string_sources import syntax_tool

FUNCTION = "__get_dirent_tail"
GENERATED_SHA256 = "512f5c6e49b3f5b83d02f049b3ac7d95a86e1586a6bfb5034049c912e0b5fa4e"


def substitute(crate, sources, *, dx_countlimit=False):
    function, original, abi, implementation = FUNCTION, GENERATED_SHA256, ABI, HELPER
    reserved = (b"DirentTailError", b"dirent_tail_offset")
    if dx_countlimit:
        function = "__get_dx_countlimit"
        original = "91f246693c4905e2ba3bee2783d209cadc77f3d4c923c9aa2245fe360b5d3222"
        abi = ABI.with_name("dx_countlimit_abi.rs")
        implementation = HELPER.with_name("dx_countlimit.rs")
        reserved = (b"DxCountError", b"dx_countlimit_offset")
    if digest(SOURCE) != SOURCE_SHA256:
        raise ValueError("unexpected E2fsprogs checksum implementation")
    modules = [name for name in sources if Path(name).name == "csum.rs"]
    changed, rows = {}, {}
    if modules:
        scanner = syntax_tool("pointer-functions")
        originals = {name: (crate / name).read_bytes() for name in modules}
        with TemporaryDirectory() as temp:
            root = Path(temp)
            hashes = set()
            for name, data in originals.items():
                checksum = sha256(data).hexdigest()
                if checksum != sources[name]:
                    raise ValueError("compiled E2fsprogs module changed")
                (root / checksum).write_bytes(data)
                hashes.add(checksum)
            scanned = json.loads(subprocess.check_output([scanner, root], input=json.dumps(sorted(hashes)).encode()))
        if scanned.keys() != hashes:
            raise ValueError("incomplete directory-walker syntax scan")
        wrapper = abi.read_bytes().split(b"\n", 1)[1].rstrip()
        helper = implementation.read_bytes()
        for module, data in originals.items():
            sites = [(left, right) for name, left, right, *_ in scanned[sources[module]] if name == function]
            if len(sites) != 1:
                continue
            left, right = sites[0]
            body = data[left:right]
            if sha256(body).hexdigest() != original:
                continue
            if any(name in data for name in reserved):
                raise ValueError("directory helper name already exists")
            padding = body.count(b"\n") - wrapper.count(b"\n")
            if padding < 0:
                raise ValueError("directory wrapper would move neighboring source locations")
            candidate = data[:left] + wrapper + b"\n" * padding + data[right:] + b"\n" + helper
            gain = len(POINTER.findall(data)) - len(POINTER.findall(candidate))
            if gain <= 0:
                raise ValueError("expected a smaller directory-walk pointer count")
            changed[module] = candidate
            rows[module] = dict(generated_sha256=original, raw_pointer_types_removed=gain)
    return changed, dict(modules=rows, canonical_sha256=SOURCE_SHA256, helper_sha256=digest(implementation),
                         abi_sha256=digest(abi), raw_pointer_types_removed=sum(r["raw_pointer_types_removed"] for r in rows.values()))
