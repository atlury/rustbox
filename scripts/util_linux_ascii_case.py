"""Replace pinned util-linux comparisons with the canonical byte-at-a-time Rust reader."""
# SPDX-License-Identifier: LGPL-2.1-or-later
from hashlib import sha256
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from prune_private_inlines import POINTER
from test_util_linux_ascii_case import HEADER, HEADER_SHA256, HELPER
from verify_c_string_sources import syntax_tool
from verify_unused_type_rebase import digest


GENERATED = {
    "c_strcasecmp": "12b57d4a0f902b9c384d0b95449c9868765ddeb86aad5b824705f25522d7c1cd",
    "c_strncasecmp": "c4f6aae214d561683d60c1e03e7b726dc07a22c565f88e1c6ab4f5ece8272820",
}


def substitute(crate, sources):
    if digest(HEADER) != HEADER_SHA256:
        raise ValueError("unexpected canonical util-linux byte comparisons")
    wrappers = {name: HELPER.with_name(name + "_abi.rs") for name in GENERATED}
    changes, modules = {}, {}
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        targets = {}
        for name, expected in sources.items():
            data = (crate / name).read_bytes()
            if not any(b"fn " + fn.encode() + b"(" in data for fn in GENERATED):
                continue
            if sha256(data).hexdigest() != expected:
                raise ValueError("compiled util-linux module changed")
            if expected not in targets:
                (root / expected).write_bytes(data)
            targets.setdefault(expected, []).append(name)
        if targets:
            raw = subprocess.check_output([syntax_tool("pointer-functions"), root], input=json.dumps(sorted(targets)).encode())
            parsed = json.loads(raw)
            if parsed.keys() != targets.keys():
                raise ValueError("incomplete util-linux function inventory")
            for key, files in targets.items():
                original = (root / key).read_bytes()
                result = original
                replaced = {}
                for fn, left, right, *_ in sorted(parsed[key], key=lambda row: -row[1]):
                    body = original[left:right]
                    if fn not in GENERATED or sha256(body).hexdigest() != GENERATED[fn]:
                        continue
                    if fn in replaced or b"rustbox_ascii_casecmp" in original:
                        raise ValueError("duplicate util-linux byte reader")
                    wrapper = b"#[inline]\n" + wrappers[fn].read_bytes().split(b"\n", 1)[1].rstrip()
                    padding = body.count(b"\n") - wrapper.count(b"\n")
                    gain = len(POINTER.findall(body)) - len(POINTER.findall(wrapper))
                    if padding < 0 or gain != 4:
                        raise ValueError("unexpected change to canonical comparison extent or pointer count")
                    result = result[:left] + wrapper + b"\n" * padding + result[right:]
                    replaced[fn] = gain
                if replaced:
                    result += b"\n" + HELPER.read_bytes()
                    if len(POINTER.findall(original)) - len(POINTER.findall(result)) != sum(replaced.values()):
                        raise ValueError("whole-module pointer count differs from the function replacements")
                    for name in files:
                        changes[name] = result
                        modules[name] = replaced
    return changes, dict(modules=modules, generated_sha256=GENERATED, header_sha256=HEADER_SHA256,
                         abi_sha256={n: digest(p) for n, p in wrappers.items()}, helper_sha256=digest(HELPER),
                         raw_pointer_types_removed=sum(sum(v.values()) for v in modules.values()))


def rank(control, selection):
    from build_ffi_cohort import ASCII_CASE, NoReduction, build
    from grouped_small_batches import batch_name
    from verify_c_string_sources import census_scanners
    from verify_unused_type_rebase import read
    base = read(selection)
    if digest(control) != base["parent_link_sha256"]:
        raise ValueError("byte-comparison ranking requires the selected compiler control")
    rows = {}
    with census_scanners():
        for key in read(control)["source_library_sha256"]:
            if Path(key).parts[2] != "util-linux-2.42.4" or not batch_name(key):
                continue
            parent = base["archives"].get(key, {}).get("pilot")
            try:
                row = build(control, key, parent, [ASCII_CASE])
            except NoReduction:
                continue
            rows[key] = row["ffi_passes"][ASCII_CASE]
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), archives=rows,
                pointer_types=sum(r["facts"]["raw_pointer_types_removed"] for r in rows.values()))


if __name__ == "__main__":
    import argparse
    from verify_unused_type_rebase import write_result
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("control", "selection", "output"):
        cli.add_argument(field, type=Path)
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection))
