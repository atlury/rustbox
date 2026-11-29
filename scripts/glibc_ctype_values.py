"""Replace complete generated glibc byte classification and case-conversion expressions."""
# SPDX-License-Identifier: 0BSD
import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import re
import subprocess
from tempfile import TemporaryDirectory

from prune_private_inlines import POINTER
from rank_ctype_bytes import FLAGS, matches, selected_helper
from test_glibc_case_values import HELPER as CASE_HELPER
from verify_c_string_sources import census_scanners, syntax_tool
from verify_unused_type_rebase import ROOT, digest, read, write_result

SCANNER = ROOT / "tools/private-inlines/examples/ctype-value-sites.rs"
CASE_FUNCTIONS = {
    b"tolower": "ab62d7ba1075baf8e231c223c4a7aabb600f8434e6c124fc9b48385dc6249cf3",
    b"toupper": "a163f419d8f355a97e7cb63b5f6e7554c41f1715a0c19123f08813139955ca2d",
}
INT = rb"::core::ffi::c_int"
WORD = rb"[A-Za-z_]\w*"
# These arguments read a scalar or a byte through an existing pointer. The
# generated macro evaluates the argument once and cannot change the thread locale.
PURE_INT = re.compile(rb"(?:\*\s*)?" + WORD +
                      rb"(?:\s*\.offset\(\s*0\s+as\s+" + INT + rb"\s+as\s+isize\s*\))?"
                      rb"(?:\s+as\s+::core::ffi::c_(?:char|uchar|schar))*\s+as\s+" + INT)
CASE_BLOCK = b"""{
let mut __res: ::core::ffi::c_int = 0;
if ::core::mem::size_of::<TYPE>() as usize > 1 as usize {
if 0 != 0 { let mut __c: ::core::ffi::c_int = VALUE;
__res = (if __c < -(128 as ::core::ffi::c_int) || __c > 255 as ::core::ffi::c_int
{ __c as __int32_t } else { *(*__ctype_NAME_loc()).offset(__c as isize) }) as ::core::ffi::c_int;
} else { __res = NAME(VALUE); }
} else { __res = *(*__ctype_NAME_loc()).offset(VALUE as isize) as ::core::ffi::c_int; }
__res }"""


def removes_table_reads(passes):
    stage = passes.get("glibc-ctype-values", {})
    return (bool(stage) and stage["before"] != stage["after"] and bool(stage["facts"].get("actions"))
            and all(isinstance(n, int) and n > 0 for n in stage["facts"]["actions"].values()))


def compact(data):
    return b"".join(data.split()).replace(b",)", b")")


def case_block(body):
    typ = re.search(rb"size_of::<(::core::ffi::c_(?:schar|uchar|char))>", body)
    value = re.search(rb"let\s+mut\s+__c:\s*" + INT + rb"\s*=\s*([^;]+);", body)
    name = re.search(rb"__ctype_(to(?:lower|upper))_loc", body)
    if not typ or not name or not value or not PURE_INT.fullmatch(value[1].strip()):
        return None
    expected = CASE_BLOCK.replace(b"TYPE", typ[1]).replace(b"NAME", name[1]).replace(b"VALUE", value[1])
    if compact(body) != compact(expected):
        return None
    # The AST span is the entire block. Braces keep it a block when it is used
    # as an if/else branch or a match arm.
    return b"{ crate::rustbox_ctype_case::" + name[1][2:] + b"(" + b" ".join(value[1].split()) + b") }"


def inspect(data, sites):
    declared = {name for index, name in enumerate(FLAGS) for kind, start, end in sites
                if kind == "mask_flag" and re.fullmatch(
                    rb"(?:pub )?const _IS" + name.encode() + rb":\s*\w+\s*=\s*" +
                    str(int.from_bytes((1 << index).to_bytes(2, "big"), "little")).encode() + rb";", data[start:end])}
    masks = {m.span(): m for m in matches(data) if m["flag"].decode() in declared}
    actions = []
    for kind, start, end in sites:
        body = data[start:end]
        if kind == "mask":
            m = masks.get((start, end))
            if m:
                value = m["value"].strip()
                actions.append((start, end, b"crate::rustbox_ctype::" + m["flag"] + b"(" + value + b" as u8)",
                                "mask_" + m["flag"].decode()))
        elif kind == "case_block":
            change = case_block(body)
            if change:
                actions.append((start, end, change, "byte_case_macro"))
        elif kind == "case_function":
            for name, checksum in CASE_FUNCTIONS.items():
                prefix = b'#[inline]\nunsafe extern "C" '
                if body.startswith(prefix + b"fn " + name + b"(") and sha256(body[len(prefix):]).hexdigest() == checksum:
                    signature = body[:body.index(b"{") + 1]
                    actions.append((start, end, signature + b"\n    crate::rustbox_ctype_case::" + name[2:]
                                    + b"(__c)\n}", "guarded_case_function"))
    actions.sort()
    if any(a[1] > b[0] for a, b in zip(actions, actions[1:])):
        raise ValueError("overlapping glibc expression edits")
    return actions


def syntax(blobs):
    with TemporaryDirectory() as tmp:
        store = Path(tmp)
        for h, data in blobs.items():
            if sha256(data).hexdigest() != h:
                raise ValueError("changed Rust input during ctype scan")
            (store / h).write_bytes(data)
        ranges = json.loads(subprocess.check_output([syntax_tool("ctype-value-sites"), store],
                                                    input=json.dumps(list(blobs)).encode()))
    if ranges.keys() != blobs.keys():
        raise ValueError("incomplete ctype syntax scan")
    return ranges


def remove_unused_getters(files, original, ranges):
    """Remove only parsed imports and declarations with no surviving crate-wide references."""
    removed = {}
    for symbol in (b"__ctype_b_loc", b"__ctype_tolower_loc", b"__ctype_toupper_loc"):
        imported = re.compile(rb"\buse crate::(?:\w+::)+" + symbol + rb";")
        result_type = rb"::core::ffi::c_ushort" if symbol == b"__ctype_b_loc" else rb"(?:__int32_t|i32)"
        decl = re.compile(rb"(?m)^    ((?:pub\(crate\) )?fn " + symbol + rb"\(\) -> \*mut \*const " + result_type + rb";)")
        patches = {}
        for mod, data in files.items():
            if symbol not in data:
                continue
            before = original[mod]
            sites = set(map(tuple, ranges.get(sha256(before).hexdigest(), ())))
            if (any(("getter_import", *m.span()) not in sites for m in imported.finditer(before))
                    or any(("getter_decl", *m.span(1)) not in sites for m in decl.finditer(before))):
                break
            # The expression edits preserve all import and extern declarations.
            # Reject a changed set before applying their new byte offsets.
            if imported.findall(before) != imported.findall(data) or decl.findall(before) != decl.findall(data):
                break
            stripped = decl.sub(b"", imported.sub(b"", data))
            if symbol in stripped:
                break
            patches[mod] = stripped
        else:
            for mod, data in patches.items():
                removed[mod] = removed.get(mod, 0) + len(POINTER.findall(files[mod])) - len(POINTER.findall(data))
                files[mod] = data
    return {m:n for m,n in removed.items() if n}


def portable_helper(flags):
    # These compiler inputs use editions through 2021, including the 2023 nightly.
    return selected_helper(*(f for f in FLAGS if f in flags)).replace(b'unsafe extern "C" {', b'extern "C" {')


def transform(files, original, ranges):
    actions, modules = Counter(), {}
    flags = set()
    need_case = False
    for m, data in original.items():
        h = sha256(data).hexdigest()
        if h not in ranges:
            continue
        edits = inspect(data, ranges[h])
        if not edits:
            continue
        counts = Counter()
        for start, end, new, label in reversed(edits):
            padding = data[start:end].count(b"\n") - new.count(b"\n")
            if padding < 0:
                raise ValueError("ctype edit exceeds its original source extent")
            data = data[:start] + new + b"\n" * padding + data[end:]
            counts[label] += 1
            if label.startswith("mask_"):
                flags.add(label[5:])
            else:
                need_case = True
        files[m] = data
        modules[m] = dict(counts)
        actions.update(counts)
    if not actions:
        return {}, dict(modules={}, raw_pointer_types_removed=0)
    root = "lib.rs"
    lib = files[root]
    if flags:
        # The generated crate root is separate from its upstream implementation files.
        if re.search(rb"\brustbox_ctype\b", lib):
            previous = {f.decode() for f in re.findall(rb"classification!\((\w+),", lib)}
            checked = selected_helper(*(f for f in FLAGS if f in previous))
            compatible = portable_helper(previous)
            variants = [v for v in (checked, compatible) if lib.count(v) == 1]
            if len(variants) != 1 or lib.count(b"mod rustbox_ctype {") != 1:
                raise ValueError("unknown preexisting classification helper")
            flags.update(previous)
            lib = lib.replace(variants[0], portable_helper(flags))
        else:
            lib += b"\n" + portable_helper(flags)
    if need_case:
        case_source = CASE_HELPER.read_bytes()
        if b"mod rustbox_ctype_case {" not in lib:
            lib += b"\n" + case_source
        elif lib.count(case_source) != 1 or lib.count(b"mod rustbox_ctype_case {") != 1:
            raise ValueError("unexpected prior case helper")
    files[root] = lib
    stripped = remove_unused_getters(files, original, ranges)
    changed = {m:v for m,v in files.items() if v != original[m]}
    gain = sum(len(POINTER.findall(original[m])) - len(POINTER.findall(v)) for m,v in changed.items())
    if gain != sum(stripped.values()):
        raise ValueError("ctype declaration census differs from the compiler source edits")
    return changed, dict(modules=modules, actions=dict(actions), removed_declaration_types=stripped,
                         scanner_sha256=digest(SCANNER), raw_pointer_types_removed=gain)


def substitute(crate, sources):
    original = {m:(crate / m).read_bytes() for m in sources}
    if any(sha256(b).hexdigest() != sources[m] for m,b in original.items()):
        raise ValueError("unexpected ctype compiler inputs")
    blobs = {sources[m]:b for m,b in original.items() if b"__ctype_" in b}
    return transform(dict(original), original, syntax(blobs))


@census_scanners()
def rank(control, selection):
    from qualify_unused_type_batch import inspect_selection
    blobs, crates = {}, {}
    def visit(key, module, checksum, data):
        if Path(key).suffix != ".a" or (b"__ctype_" not in data and b"rustbox_ctype" not in data and str(module) != "lib.rs"):
            return
        h = checksum.hex()
        blobs[h] = data
        crates.setdefault(str(key), {})[str(module)] = h
    inspect_selection(control, selection, visit)
    ranges = syntax({h: data for h, data in blobs.items() if b"__ctype_" in data})
    rows, counts = {}, Counter()
    for key, sources in crates.items():
        if "lib.rs" not in sources:
            continue
        original = {m:blobs[h] for m,h in sources.items()}
        edits, facts = transform(dict(original), original, ranges)
        if edits:
            rows[key] = dict(facts=facts, outputs={m:sha256(data).hexdigest() for m,data in edits.items()})
            counts.update(facts["actions"])
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), archives=rows, actions=dict(counts),
                raw_pointer_types_removed=sum(row["facts"]["raw_pointer_types_removed"] for row in rows.values()))


@census_scanners()
def grouped_gnu(control, selection):
    """Independently replay the cumulative sources used by the GNU parser batch."""
    from build_ffi_cohort import ARGP_COLUMNS, ARGP_INPUT, ARGP_SHORT, BASENAME, CTYPE_VALUES, GETOPT_EXCHANGE, build
    from recount_identical_ffi import preserves_traversals, traversal_facts
    base = read(selection)
    known = read(ROOT / "evidence/gnulib-argp-short-combined.json")
    if known["selection_sha256"] != digest(selection) or known["control_sha256"] != digest(control):
        raise ValueError("expected the checked GNU parser compiler selection")
    inputs = {}
    for key, pinned in known["inputs"].items():
        order = [GETOPT_EXCHANGE]
        if Path(key).parts[2] == "inetutils-2.8":
            order.extend((ARGP_COLUMNS, ARGP_INPUT, BASENAME))
        parent = base["archives"][key]["pilot"]
        row = build(control, key, parent, [*order, ARGP_SHORT, CTYPE_VALUES])
        stage = row["ffi_passes"][CTYPE_VALUES]
        if (stage["before"] != pinned["combined_sources_sha256"] or not preserves_traversals(parent, row)
                or not traversal_facts(row)[CTYPE_VALUES]["actions"]):
            raise ValueError(f"unexpected inputs to the GNU table substitution in {key}")
        inputs[key] = stage
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), inputs=inputs)


@census_scanners()
def package_waves(control, selection):
    from build_ffi_cohort import CTYPE_VALUES, OPTION_BOUNDS, build
    from build_package_pointer_wave import wave_plan
    from qualify_coreutils_help_nodes import option_order, facts as coreutils_facts
    from qualify_util_linux_exclusive import order as util_linux_order, facts as util_linux_facts
    from qualify_glibc_ctype_values import reviewed
    queue = ROOT / "batches/package-pointer-queue.json"
    parents = read(selection)["archives"]
    inputs = {}
    for index in range(1, len(read(queue)) + 1):
        plan = wave_plan(control, selection, queue, index)
        for key, targets in plan["pending_passes"].items():
            if CTYPE_VALUES not in targets or key in inputs:
                continue
            parent = parents[key]["pilot"]
            if plan["target"] == OPTION_BOUNDS:
                order = option_order(parent, ctype=True)
                row = build(control, key, parent, order)
                coreutils_facts(row)
            else:
                order = util_linux_order(parent, targets)
                row = build(control, key, parent, order)
                util_linux_facts(row, targets)
            stage = row["ffi_passes"][CTYPE_VALUES]["facts"]
            if stage != reviewed(key, control):
                raise ValueError(f"package composition changes the reviewed table expressions in {key}")
            inputs[key] = dict(wave=index, order=order, source_sha256=row["candidate_sources_sha256"], facts=stage)
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), inputs=inputs)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    modes = cli.add_mutually_exclusive_group()
    modes.add_argument("--package-waves", action="store_true", help="replay Coreutils and util-linux package inputs")
    modes.add_argument("--grouped-gnu", action="store_true", help="measure expressions on the grouped GNU parser sources")
    for name in ("control", "selection", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    scan = package_waves if args.package_waves else grouped_gnu if args.grouped_gnu else rank
    write_result(args.output, scan(args.control, args.selection))
