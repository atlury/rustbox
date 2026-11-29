"""Bound GNU version-etc author-array reads in the exact compiler-selected implementations."""
# SPDX-License-Identifier: GPL-3.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import re

from gnulib_getopt_exchange import functions
from prune_private_inlines import POINTER
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import ROOT, digest, read, write_result

VA = "31043521010f620869d5fe69c17ad287a7de6f60ce8522701e3f640b28c21fec"
COUNTED = {
    "6e4dfebfa3b2d7eda1e9076d9fd043fb4f20283a39b520357dba3614d2a332c0",
    "93bd952dda2b63e9d3966c30f2c288cc729feebde87c86672d4327fb6bcf2c10",
    "ade923cab83080a0d7c9c4406cfe9ecdb876eb0236089486804e551406a3aa33",
    "ea1e7381c1fb6906e7560118b40f34117a704acf21a636257e467beffd580ffc",
}
SOURCES = {p: "lib" for p in ("diffutils-3.12", "grep-3.12", "inetutils-2.8", "sed-4.10")}
SOURCES.update({"findutils-4.10.0":"gl/lib", "tar-1.35":"gnu"})
OFFSET = re.compile(rb"\*authors\.offset\((\d) as ::core::ffi::c_int as isize\)")
ARMS = re.compile(rb"^        ([1-9]|_) => \{\n            fprintf\(\n                stream,\n"
                  rb"                (.*?),\n(                \*authors\.offset\(.*?)"
                  rb"            \);\n        \}", re.DOTALL | re.MULTILINE)


def replace_function(data):
    checksum = sha256(data).hexdigest()
    if checksum == VA:
        # The public counted function determines the element type for this pointer array.
        # Keep the ABI-matched va_list extraction and the ten-argument cap.
        old = b"[::core::ptr::null::<\n        ::core::ffi::c_char,\n    >(); 10]"
        data = data.replace(b"authtab: [*const ::core::ffi::c_char; 10] = " + old,
                            b"authtab = [::core::ptr::null::<::core::ffi::c_char>(); 10]")
        data = data.replace(b"&raw mut authtab as *mut *const ::core::ffi::c_char", b"authtab.as_ptr()")
        return data
    if checksum not in COUNTED:
        return None
    arms = []
    def replace_arm(match):
        label, fmt, payload = match.groups()
        n = 9 if label == b"_" else int(label)
        calls = OFFSET.findall(payload)
        if calls != [str(i).encode() for i in range(n)] or re.sub(rb"[\s,]+", b"", OFFSET.sub(b"", payload)):
            raise ValueError("unexpected author index, argument order or extra expression")
        arms.append(label)
        # Resolve gettext before borrowing the table. The reference's last use is
        # the extraction of the pointer arguments, before entering stdio again.
        indexed = OFFSET.sub(lambda m: b"names[" + m[1] + b"]", payload)
        return (b"        " + label + b" => {\n            let format = " + fmt + b";\n"
                b"            let names = ::core::slice::from_raw_parts(authors, " + str(n).encode() + b");\n"
                b"            fprintf(stream, format,\n" + indexed + b"            );\n        }")
    result = ARMS.sub(replace_arm, data)
    if arms != [str(i).encode() for i in range(1, 10)] + [b"_"] or len(OFFSET.findall(data)) != 54 or OFFSET.search(result):
        raise ValueError("expected all ten nonempty branches of the GNU author-count switch")
    return result


def edit(data):
    if b'fn version_etc_arn(' not in data or b'fn version_etc_va(' not in data:
        return None
    spans = [r for r in functions(data) if r[0] in ("version_etc_arn", "version_etc_va")]
    if len(spans) != 2 or len({r[0] for r in spans}) != 2:
        return None
    layers = {}
    for name,a,b,types,derefs,offsets in sorted(spans, key=lambda r:r[1], reverse=True):
        before = data[a:b]
        after = replace_function(before)
        if after is None:
            return None
        parsed, = functions(after)
        gain = len(POINTER.findall(before)) - len(POINTER.findall(after))
        if (parsed[0] != name or parsed[3:] != [types-gain,0,0]
                or (name == "version_etc_arn" and (derefs, offsets, gain) != (54,54,0))
                or (name == "version_etc_va" and gain != 3)):
            raise ValueError("unexpected author table ABI or unsafe access count")
        padding = before.count(b"\n") - after.count(b"\n")
        if padding < 0:
            raise ValueError("author replacement exceeds its source extent")
        data = data[:a] + after + b"\n" * padding + data[b:]
        layers[name] = dict(before=sha256(before).hexdigest(), after=sha256(after).hexdigest(),
                            raw_pointer_types_removed=gain, offsets_removed=offsets, dereferences_removed=derefs)
    return data,layers


def substitute(crate, sources):
    edits, details = {}, {}
    for mod,h in sources.items():
        if Path(mod).name != "version_etc.rs":
            continue
        data = (crate / mod).read_bytes()
        if sha256(data).hexdigest() != h:
            raise ValueError("GNU author module changed during source substitution")
        change = edit(data)
        if change:
            edits[mod], details[mod] = change
    gain = sum(f["raw_pointer_types_removed"] for row in details.values() for f in row.values())
    return edits,dict(modules=details,raw_pointer_types_removed=gain)


def ranked_facts(key):
    stages = read(ROOT / "evidence/gnulib-version-authors-source.json")["archives"][key]
    modules = {m:r["functions"] for m,r in stages.items()}
    return dict(modules=modules, raw_pointer_types_removed=sum(f["raw_pointer_types_removed"]
                for fs in modules.values() for f in fs.values()))


@census_scanners()
def rank(control, selection, bodies=None):
    from qualify_unused_type_batch import inspect_selection
    rows = {}
    if bodies:
        bodies.mkdir(exist_ok=True, parents=True)
    def visit(key, mod, h, data):
        if Path(key).parts[2] not in SOURCES or Path(mod).name != "version_etc.rs":
            return
        change = edit(data)
        if change:
            new,layers = change
            rows.setdefault(str(key),{})[str(mod)] = dict(before=h.hex(), after=sha256(new).hexdigest(), functions=layers)
            if bodies:
                for name,a,b,*_ in functions(data):
                    if name in layers:
                        (bodies / (layers[name]["before"] + ".rs")).write_bytes(data[a:b])
    inspect_selection(control, selection, visit)
    return dict(control_sha256=digest(control),selection_sha256=digest(selection),archives=rows,
                canonical={p:digest(ROOT/"work/upstream"/p/sub/"version-etc.c") for p,sub in SOURCES.items()})


@census_scanners()
def combined(control, selection):
    from build_ffi_cohort import ARGP_COLUMNS, ARGP_INPUT, ARGP_SHORT, BASENAME, CTYPE_VALUES, GETOPT_EXCHANGE, VERSION_AUTHORS, build
    from recount_identical_ffi import preserves_traversals, traversal_facts
    rank = read(ROOT / "evidence/gnulib-version-authors-source.json")
    if digest(selection) != rank["selection_sha256"] or digest(control) != rank["control_sha256"]:
        raise ValueError("combined replay requires the ranked compiler inputs")
    parents = read(selection)["archives"]
    paths = read(ROOT / "evidence/gnulib-basename-source.json")["archives"]
    inputs = {}
    for key in rank["archives"]:
        package = Path(key).parts[2]
        order = []
        if package in ("tar-1.35", "inetutils-2.8"):
            order.append(GETOPT_EXCHANGE)
        if package == "inetutils-2.8":
            order.extend((ARGP_COLUMNS, ARGP_INPUT))
        if key in paths:
            order.append(BASENAME)
        if package in ("tar-1.35", "inetutils-2.8"):
            order.append(ARGP_SHORT)
        order.extend((CTYPE_VALUES, VERSION_AUTHORS))
        parent = parents[key]["pilot"]
        prior = traversal_facts(parent)
        row = build(control, key, parent, [stage for stage in order if stage not in prior])
        facts = traversal_facts(row)[VERSION_AUTHORS]
        if facts != ranked_facts(key) or not preserves_traversals(parent, row):
            raise ValueError(f"combined author-array source differs in {key}")
        inputs[key] = dict(stages=order, parent_sources_sha256=parent["candidate_sources_sha256"],
                           candidate_sources_sha256=row["candidate_sources_sha256"], facts=facts)
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), inputs=inputs)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for n in ("control", "selection", "output"):
        cli.add_argument(n, type=Path)
    cli.add_argument("--bodies", type=Path)
    cli.add_argument("--combined", action="store_true", help="replay the edits with other pending GNU transformations")
    args = cli.parse_args()
    if args.combined and args.bodies:
        cli.error("--bodies belongs to the independent source scan")
    result = combined(args.control, args.selection) if args.combined else rank(args.control, args.selection, args.bodies)
    write_result(args.output, result)
