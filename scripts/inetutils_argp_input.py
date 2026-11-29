"""Replace GNU parser-group input lookup on the exact initialized group array."""
# SPDX-License-Identifier: LGPL-3.0-or-later
from hashlib import sha256
from pathlib import Path

from gnulib_getopt_exchange import functions
from prune_private_inlines import POINTER
from test_inetutils_argp_input import CANONICAL, HELPER, LAYOUT_HASH, SOURCE, layout
from verify_unused_type_rebase import digest, read, write_result

ORIGINAL = "1e7d347512c405431030daf99526994f7f602c2a7fdcfd26dae492f3fc10be90"
FIELDS = ("parser", "argp", "short_end", "args_processed", "parent", "parent_index", "input", "child_inputs", "hook")


def substitute(crate, sources):
    if digest(SOURCE) != CANONICAL:
        raise ValueError("GNU parser changed")
    edits, modules = {}, {}
    helper = b"#[no_mangle]\n" + HELPER.read_bytes().split(b"\n", 1)[1].rstrip()
    for name, checksum in sources.items():
        if Path(name).name != "argp_parse.rs":
            continue
        data = (crate / name).read_bytes()
        if sha256(data).hexdigest() != checksum:
            raise ValueError("GNU parser compiler source changed")
        for fn, left, right, *_ in functions(data):
            if fn != "_argp_input" or sha256(data[left:right]).hexdigest() != ORIGINAL:
                continue
            ctor = data.split(b'unsafe extern "C" fn convert_options(', 1)[-1].split(b'unsafe extern "C" fn parser_convert(', 1)[0]
            if (any(f"(*group).{field} =".encode() not in ctor for field in FIELDS)
                    or b"(*parser).egroup = convert_options(" not in data
                    or b"(*parser).egroup = (*parser).groups;" not in data
                    or sha256(layout(data)).hexdigest() != LAYOUT_HASH):
                raise ValueError("GNU group initialization, range or compiler layout changed")
            pad = data[left:right].count(b"\n") - helper.count(b"\n")
            if name in edits or pad < 0:
                raise ValueError("unexpected GNU group lookup extent")
            edits[name] = data[:left] + helper + b"\n" * pad + data[right:]
            modules[name] = len(POINTER.findall(data[left:right])) - len(POINTER.findall(helper))
            if modules[name] != 3:
                raise ValueError("unexpected group lookup pointer inventory")
    return edits, dict(modules=modules, raw_pointer_types_removed=sum(modules.values()), canonical_sha256=CANONICAL,
                       generated_sha256=ORIGINAL, helper_sha256=digest(HELPER))


def rank(control, selection):
    from build_ffi_cohort import ARGP_COLUMNS, ARGP_INPUT, GETOPT_EXCHANGE, build
    from verify_c_string_sources import census_scanners
    current = read(selection)
    archives = {}
    with census_scanners():
        for key in sorted(read(control)["source_library_sha256"]):
            if Path(key).parts[2] == "inetutils-2.8":
                parent = current["archives"].get(key, {}).get("pilot")
                item = build(control, key, parent, [GETOPT_EXCHANGE, ARGP_COLUMNS, ARGP_INPUT])
                archives[key] = item["ffi_passes"][ARGP_INPUT]
    return dict(archives=archives, control_sha256=digest(control), selection_sha256=digest(selection),
                raw_pointer_types_removed=sum(row["facts"]["raw_pointer_types_removed"] for row in archives.values()))


if __name__ == "__main__":
    import argparse
    cli = argparse.ArgumentParser(description=__doc__)
    for arg in ("control", "selection", "output"):
        cli.add_argument(arg, type=Path)
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection))
