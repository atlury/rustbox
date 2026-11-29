"""Replace the pinned inet_addr_match function in IPRoute2 compiler inputs."""
# SPDX-License-Identifier: GPL-2.0-only
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from prune_private_inlines import POINTER
from test_iproute2_prefix_match import CANONICAL, HEADER, HEADER_SHA, HELPER, SOURCE, digest
from verify_c_string_sources import syntax_tool

ORIGINAL = "b19d8a838228457f9e4f2165d1873aa47f17b1f9b3467132a8cc5cfcb21f8958"


def rewrite(data):
    if b'pub unsafe extern "C" fn inet_addr_match(' not in data:
        return None
    with TemporaryDirectory() as temp:
        key = sha256(data).hexdigest()
        (Path(temp) / key).write_bytes(data)
        rows = json.loads(subprocess.check_output([syntax_tool("pointer-functions"), temp],
                                                  input=json.dumps([key]).encode()))[key]
    match, = (r for r in rows if r[0] == "inet_addr_match")
    _, start, end, pointers, _, _ = match
    old = data[start:end]
    if sha256(old).hexdigest() != ORIGINAL:
        return None
    new = HELPER.read_bytes().split(b"#[no_mangle]", 1)[1]
    new = b"#[no_mangle]" + new.rstrip()
    if b"fn prefix_match_by" in data or b"pub data: [__u32; 64]," not in data:
        raise ValueError("unexpected IPRoute2 prefix layout or helper collision")
    padding = old.count(b"\n") - new.count(b"\n")
    if padding < 0 or pointers != 8 or len(POINTER.findall(new)) != 2:
        raise ValueError("unexpected prefix matcher signature or source span")
    return data[:start] + new + b"\n" * padding + data[end:]


def substitute(crate, sources):
    if digest(SOURCE) != CANONICAL or digest(HEADER) != HEADER_SHA:
        raise ValueError("unexpected IPRoute2 oracle")
    changes = {}
    for name, checksum in sources.items():
        if not name.endswith("/lib/utils.rs"):
            continue
        data = (crate / name).read_bytes()
        if sha256(data).hexdigest() != checksum:
            raise ValueError("IPRoute2 compiler input changed")
        candidate = rewrite(data)
        if candidate is not None:
            changes[name] = candidate
    return changes, dict(modules=sorted(changes), original_sha256=ORIGINAL, helper_sha256=digest(HELPER),
                         canonical_sha256=CANONICAL, header_sha256=HEADER_SHA,
                         raw_pointer_types_removed=6 * len(changes))


def checked_oracle(stage):
    from test_iproute2_prefix_match import ROOT, TEST
    proof = ROOT / "evidence/iproute2-prefix-match-oracle.json"
    report = json.loads(proof.read_bytes())
    sources = (SOURCE, HEADER, HELPER, TEST, ROOT / "scripts/test_iproute2_prefix_match.py")
    profiles = {r + "/" + c: dict(comparisons=26600, memcheck=True)
                for r in ("1.99.0", "nightly-2023-04-15") for c in ("gcc", "clang-18")}
    if (report["profiles"] != profiles or report["sha256"] != {str(p.relative_to(ROOT)): digest(p) for p in sources}
            or stage["canonical_sha256"] != CANONICAL or stage["header_sha256"] != HEADER_SHA
            or stage["original_sha256"] != ORIGINAL or stage["helper_sha256"] != digest(HELPER)
            or len(stage["modules"]) != 1 or stage["raw_pointer_types_removed"] != 6):
        raise ValueError("prefix matcher or canonical comparison changed")
    return dict(canonical_reference=proof.name, report_sha256=digest(proof))
