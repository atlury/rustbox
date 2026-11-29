"""Replace the private GNU help-column offset walk on the exact C2Rust table and sole caller."""
# SPDX-License-Identifier: LGPL-3.0-or-later
from hashlib import sha256
from pathlib import Path
import re

from gnulib_getopt_exchange import functions
from prune_private_inlines import POINTER
from test_inetutils_help_columns import CANONICAL, HELPER, SOURCE
from verify_unused_type_rebase import digest

FUNCTION_HASH = "490f42781f4e5676733a939762133dff2ff3a2da5a1510de258efcae0137a124"
TABLE_HASH = "e542be36a773c69044b35116239e41d1df54345c1588f31bb10aab03b6eb5408"
OLD_CALL = b"validate_uparams(state, &raw mut new_params);"
NEW_CALL = b"validate_uparams(state, &new_params);"


def substitute(crate, sources):
    if digest(SOURCE) != CANONICAL:
        raise ValueError("unrecognized GNU argp source")
    edits, modules = {}, {}
    helper = HELPER.read_bytes().split(b"\n", 1)[1].rstrip()
    for name, checksum in sources.items():
        if Path(name).name != "argp_help.rs":
            continue
        data = (crate / name).read_bytes()
        if sha256(data).hexdigest() != checksum:
            raise ValueError("compiler-selected help module changed")
        for fn, left, right, *_ in functions(data):
            if fn != "validate_uparams" or sha256(data[left:right]).hexdigest() != FUNCTION_HASH:
                continue
            table = re.search(rb"(?ms)^static mut uparam_names:.*?^(?=pub const nuparam_names:)", data)
            outside = data[:left] + data[right:]
            if (not table or sha256(table[0].strip()).hexdigest() != TABLE_HASH
                    or len(re.findall(rb"\bvalidate_uparams\b", outside)) != 1 or outside.count(OLD_CALL) != 1
                    or outside.count(b"let mut new_params: uparams = uparams;") != 1):
                continue
            padding = data[left:right].count(b"\n") - helper.count(b"\n")
            if padding < 0 or name in edits:
                raise ValueError("unexpected validation extent")
            result = (data[:left] + helper + b"\n" * padding + data[right:]).replace(OLD_CALL, NEW_CALL)
            gain = len(POINTER.findall(data)) - len(POINTER.findall(result))
            if gain != 7:
                raise ValueError("unexpected pointer count in typed column validation")
            edits[name] = result
            modules[name] = gain
    return edits, dict(modules=modules, canonical_sha256=CANONICAL, generated_sha256=FUNCTION_HASH,
                       descriptor_table_sha256=TABLE_HASH, helper_sha256=digest(HELPER),
                       raw_pointer_types_removed=sum(modules.values()))


def rank(control, selection):
    from build_ffi_cohort import ARGP_COLUMNS, GETOPT_EXCHANGE, build
    from verify_c_string_sources import census_scanners
    from verify_unused_type_rebase import read
    parent = read(selection)
    if digest(control) != parent["parent_link_sha256"]:
        raise ValueError("GNU column census belongs to another compiler control")
    rows = {}
    with census_scanners():
        for key in read(control)["source_library_sha256"]:
            if Path(key).parts[2] != "inetutils-2.8":
                continue
            original = parent["archives"].get(key, {}).get("pilot")
            row = build(control, key, original, [GETOPT_EXCHANGE, ARGP_COLUMNS])
            stage = row["ffi_passes"][ARGP_COLUMNS]
            if stage["facts"]["modules"]:
                rows[key] = stage
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), archives=rows,
                pointer_types=sum(r["facts"]["raw_pointer_types_removed"] for r in rows.values()))


if __name__ == "__main__":
    import argparse
    from verify_unused_type_rebase import write_result
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection))
