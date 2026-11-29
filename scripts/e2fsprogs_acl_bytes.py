"""Replace the pinned E2fsprogs ACL converters with bounded byte-slice implementations."""
# SPDX-License-Identifier: LGPL-2.0-only
from hashlib import sha256
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest
from prune_private_inlines import POINTER

UPSTREAM = ROOT / "work/upstream/e2fsprogs-1.47.4/lib/ext2fs"
CANONICAL = {"ext_attr.c": "8b875e69b1d277df0997159fb31130982e5e3fed517b9b6154544b1812276356",
             "ext4_acl.h": "65df095a8b1150970f63fc12b9138e1360aa1ff5ad3e483b379402aaa21537b1"}
COMPAT = ROOT / "compat/e2fsprogs"
WRAPPERS = {
    "convert_disk_buffer_to_posix_acl": ("5dd7af5794005b7a72291815a61cc436beb60ad2490940b71b9dfbb4c7eb78c1", "acl_from_disk_abi.rs"),
    "convert_posix_acl_to_disk_buffer": ("27064c302e7d29c05e4f7fcff94e624abb7795cf8159542e398a09bf24cff295", "acl_to_disk_abi.rs"),
}


def substitute(crate, sources):
    if any(digest(UPSTREAM / name) != pin for name, pin in CANONICAL.items()):
        raise ValueError("unexpected E2fsprogs ACL source or ABI")
    helper = (COMPAT / "acl_bytes.rs").read_bytes()
    changes, facts = {}, {}
    for name, expected in sources.items():
        if Path(name).name != "ext_attr.rs":
            continue
        data = (crate / name).read_bytes()
        if sha256(data).hexdigest() != expected:
            raise ValueError("E2fsprogs ACL compiler source changed")
        sites = []
        for function, (pin, filename) in WRAPPERS.items():
            signature = f'\nunsafe extern "C" fn {function}('.encode()
            if data.count(signature) != 1:
                break
            left = data.index(signature) + 1
            right = data.index(b"\n}", left) + 2
            if sha256(data[left:right]).hexdigest() != pin:
                break
            abi = (COMPAT / filename).read_bytes().split(b"\n", 1)[1].rstrip()
            padding = data[left:right].count(b"\n") - abi.count(b"\n")
            if padding < 0:
                raise ValueError("ACL wrapper would move neighboring source locations")
            sites.append((left, right, abi + b"\n" * padding))
        if len(sites) != len(WRAPPERS):
            continue
        if any(n in data for n in (b"fn acl_to_disk(", b"fn acl_from_disk(", b"fn acl_disk_entry_width(", b"fn acl_put(")):
            raise ValueError("ACL codec name already in use")
        candidate = data
        for left, right, replacement in sorted(sites, reverse=True):
            candidate = candidate[:left] + replacement + candidate[right:]
        candidate += b"\n" + helper
        gain = len(POINTER.findall(data)) - len(POINTER.findall(candidate))
        if gain <= 0:
            raise ValueError("ACL converters did not reduce pointer types")
        changes[name] = candidate
        facts[name] = gain
    return changes, dict(modules=facts, canonical_sha256=CANONICAL, helper_sha256=digest(COMPAT / "acl_bytes.rs"),
                         wrappers_sha256={name: digest(COMPAT / file) for name, (_, file) in WRAPPERS.items()},
                         raw_pointer_types_removed=sum(facts.values()))
