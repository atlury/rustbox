"""Replace the generated GNU argp short-option table walk on checked Linux compiler inputs."""
# SPDX-License-Identifier: LGPL-2.1-or-later
import argparse
from collections import Counter
from hashlib import sha256
from pathlib import Path
import re

from gnulib_getopt_exchange import functions
from prune_private_inlines import POINTER
from test_gnulib_argp_short import HEADERS, HELPER, canonical
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

SIGNATURE = b'unsafe extern "C" fn _option_is_short('
PRIVATE = b'#[inline]\n'
GENERATED = '72eaf92524504a1ec42bf6f32621f43536c788584ef8f7ba6501bee3c52033a9'
PACKAGES = {name.split('/')[0] for name in HEADERS}


def edit(source):
    if source.count(SIGNATURE) != 1:
        return None
    start = source.index(SIGNATURE)
    end = source.index(b'\n}', start) + 2
    fn = source[start:end]
    if sha256(fn[fn.index(b'fn '):]).hexdigest() != GENERATED:
        return None
    # A private item can be visible to descendants. Keep its ABI when a nested
    # module or included source could reference it, or another attribute precedes it.
    prefix = source[:start]
    unused = (prefix.endswith(PRIVATE) and not prefix[:-len(PRIVATE)].rstrip().endswith(b']')
              and source.count(b'_option_is_short') == 1
              and not re.search(rb'\b(?:mod\s+[A-Za-z_]|include\s*!|global_asm\s*!|macro_rules\s*!)', source))
    parsed = [row for row in functions(source) if row[0] == "_option_is_short"]
    if len(parsed) != 1 or parsed[0][2:] != [end, 1, 4, 1]:
        return None
    unused = unused and parsed[0][1] == start - len(PRIVATE)
    if unused:
        start -= len(PRIVATE)
        replacement = b''
    else:
        signed_max = b"pub const __SCHAR_MAX__: ::core::ffi::c_int = 127 as ::core::ffi::c_int;"
        byte_max = (b"pub const UCHAR_MAX: ::core::ffi::c_int = __SCHAR_MAX__ * 2 as ::core::ffi::c_int"
                    b"\n    + 1 as ::core::ffi::c_int;")
        if (source.count(signed_max) != 1 or source.count(byte_max) != 1
                or not re.search(rb'\bconst _ISprint:\s*\w+\s*=\s*16384;', source)):
            return None
        replacement = HELPER.read_bytes().split(b'\n', 1)[1].rstrip()
    padding = source[start:end].count(b'\n') - replacement.count(b'\n')
    if padding < 0:
        raise ValueError('short-option replacement exceeds its original extent')
    result = source[:start] + replacement + b'\n' * padding + source[end:]
    gain = len(POINTER.findall(source)) - len(POINTER.findall(result))
    if gain != int(unused):
        raise ValueError('unexpected GNU short-option type count')
    # The shared __ctype_b_loc declaration can still serve other modules.
    return result, ('unused_private_definition' if unused else 'scalar_classifier'), gain


def ranked_facts(key):
    rank = read(ROOT / "evidence/gnulib-argp-short-source.json")
    modules = {m: row["treatment"] for m, row in rank["archives"][key].items()}
    return dict(modules=modules, generated_sha256=GENERATED, helper_sha256=digest(HELPER),
                raw_pointer_types_removed=sum(v == "unused_private_definition" for v in modules.values()))


def substitute(crate, sources):
    edits, modules = {}, {}
    for name, expected in sources.items():
        source = (crate / name).read_bytes()
        if SIGNATURE not in source:
            continue
        if sha256(source).hexdigest() != expected:
            raise ValueError(f'changed GNU compiler module {name}')
        change = edit(source)
        if change:
            edits[name], modules[name], _ = change
    return edits, dict(modules=modules, generated_sha256=GENERATED, helper_sha256=digest(HELPER),
                       raw_pointer_types_removed=sum(v == 'unused_private_definition' for v in modules.values()))


@census_scanners()
def rank(control, selection):
    from qualify_unused_type_batch import inspect_selection
    stages = {}
    def visit(key, module, checksum, data):
        if Path(key).parts[2] not in PACKAGES or SIGNATURE not in data:
            return
        change = edit(data)
        if change:
            output, treatment, gain = change
            stages.setdefault(str(key), {})[str(module)] = dict(before=checksum.hex(), after=sha256(output).hexdigest(),
                                                               treatment=treatment, raw_pointer_types_removed=gain)
    inspect_selection(control, selection, visit)
    counts = Counter(m['treatment'] for row in stages.values() for m in row.values())
    return dict(archives=stages, treatments=dict(counts), selection_sha256=digest(selection), control_sha256=digest(control),
                canonical_sha256={p:sha256(canonical(p)).hexdigest() for p in HEADERS}, helper_sha256=digest(HELPER),
                raw_pointer_types_removed=sum(m['raw_pointer_types_removed'] for row in stages.values() for m in row.values()))


@census_scanners()
def combined(control, selection):
    from build_ffi_cohort import ARGP_COLUMNS, ARGP_INPUT, ARGP_SHORT, BASENAME, GETOPT_EXCHANGE, build
    from recount_identical_ffi import preserves_traversals, traversal_facts
    from test_gnulib_argp_short import checked
    checked(ROOT / "evidence/gnulib-argp-short-oracle.json")
    rank = read(ROOT / "evidence/gnulib-argp-short-source.json")
    if rank["selection_sha256"] != digest(selection) or rank["control_sha256"] != digest(control):
        raise ValueError("combined GNU replay requires the same pinned compiler inputs as the independent scan")
    parents = read(selection)["archives"]
    inputs = {}
    for key in rank["archives"]:
        stages = [GETOPT_EXCHANGE]
        if Path(key).parts[2] == "inetutils-2.8":
            stages.extend((ARGP_COLUMNS, ARGP_INPUT, BASENAME))
        parent = parents[key]["pilot"]
        row = build(control, key, parent, [*stages, ARGP_SHORT])
        facts = traversal_facts(row)[ARGP_SHORT]
        if facts != ranked_facts(key) or not preserves_traversals(parent, row):
            raise ValueError(f"combined parser source differs from the independent short-option replay in {key}")
        inputs[key] = dict(combined_sources_sha256=row["candidate_sources_sha256"],
                           cumulative_gain=row["raw_pointer_types_removed"] - parent["raw_pointer_types_removed"],
                           stage_gain=facts["raw_pointer_types_removed"])
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), inputs=inputs)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--combined", action="store_true", help="replay on the grouped parser and basename compiler inputs")
    for name in ('control', 'selection', 'output'):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, (combined if args.combined else rank)(args.control, args.selection))
