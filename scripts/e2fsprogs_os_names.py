"""Replace the canonical E2fsprogs OS-name pointer table on selected compiler inputs."""
# SPDX-License-Identifier: LGPL-2.0-only
from hashlib import sha256
from pathlib import Path

from check_cargo_private_inlines import ROOT, digest
from e2fsprogs_source_pair import selected_module
from prune_private_inlines import POINTER

MODULE = "/lib/e2p/ostype.rs"
SOURCE = "e2fsprogs-1.47.4/lib/e2p/ostype.c"
CANONICAL = "5e12bfc0294cb2e03e3abff9b1bcbfedd8b94fa08b2c859c63e5b70f8bfa5974"
HELPER = ROOT / "compat/e2fsprogs/os_names.rs"
TRANSLATIONS = {
    # Canonical C2Rust, followed by the checked static-string and full-string variants.
    "4132b69ab32cc72eb872dabd7d36e1d0beb1744cd1a489e2fb3882d349e11739",
    "cb8582f89edae90e36b02d80065d77c298543b7c8989debea712d0cca754297a",
    "7a38897851cb11d687dd014bf94d8628d62058da7872dab3dcab02874b30b9a0",
}


def replace(data):
    if any(digest(ROOT / "work" / stage / SOURCE) != CANONICAL for stage in ("upstream", "normalized")):
        raise ValueError("E2fsprogs OS-name source changed")
    start = b"static mut os_tab:"
    head, found, tail = data.partition(start)
    translated = sha256((found + tail).rstrip()).hexdigest()
    if not found or translated not in TRANSLATIONS or b"E2P_OS_NAMES" in head or b"os_tab" in head:
        raise ValueError("unexpected OS-name table or lookup functions")
    helper = HELPER.read_bytes()
    result = head + helper
    removed = len(POINTER.findall(data)) - len(POINTER.findall(result))
    if removed <= 0:
        raise ValueError("OS-name table did not reduce compiler pointer types")
    return result, dict(canonical_sha256=CANONICAL, translated_table_sha256=translated,
                        helper_sha256=sha256(helper).hexdigest(), raw_pointer_types_removed=removed)


def substitute(crate, sources):
    return selected_module(crate, sources, MODULE, replace)


def rank(link, selection, rankings, compose):
    from build_ffi_cohort import E2FS_OS_NAMES, LEAF_LAYOUTS, build, literal_pass, ranked_inputs
    from qualify_ffi_cohort import remaining_passes
    from qualify_unused_type_batch import inspect_selection
    from verify_unused_type_rebase import read

    sources = {}

    def collect(archive, module, checksum, data):
        if not str(module).endswith(MODULE):
            return
        key = str(archive)
        if key in sources or Path(key).parts[2] != "e2fsprogs-1.47.4":
            raise ValueError("ambiguous selected OS-name module")
        _, facts = replace(data)
        sources[key] = dict(module=str(module), module_sha256=checksum.hex(), standalone_pass=facts)

    selected, pinned = inspect_selection(link, selection, collect)
    release = read(link)
    ffi = ranked_inputs(link, rankings) if rankings else {}
    if not sources:
        raise ValueError("selection has no E2fsprogs OS-name modules")
    if compose:
        for key, item in sorted(sources.items()):
            parent = selected["archives"].get(key, {}).get("pilot")
            order = remaining_passes(parent, [*ffi.get(key, {}), literal_pass(release, key), LEAF_LAYOUTS, E2FS_OS_NAMES])
            row = build(link, key, parent, order)
            passes = row["ffi_passes"]
            item.update(order=order, before=passes[order[0]]["before"], after=row["candidate_sources_sha256"],
                        pointer_types_by_pass={n: passes[n]["facts"]["raw_pointer_types_removed"] for n in order})
    return dict(compiler_control_sha256=digest(link), compiler_selection_sha256=pinned,
                selected_raw_pointer_types=selected["counts"]["all"]["after"], archives=sources,
                standalone_pointer_types_removed=sum(s["standalone_pass"]["raw_pointer_types_removed"] for s in sources.values()))


if __name__ == "__main__":
    import argparse
    import json
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("control", type=Path)
    parser.add_argument("selection", type=Path)
    parser.add_argument("--compose", action="store_true", help="also replay checked literals and shared leaf layouts")
    parser.add_argument("--declaration-ranking", type=Path, action="append", default=[])
    args = parser.parse_args()
    print(json.dumps(rank(args.control, args.selection, args.declaration_ranking, args.compose), indent=2, sort_keys=True))
