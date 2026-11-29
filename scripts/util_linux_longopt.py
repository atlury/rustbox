"""Borrow fixed util-linux option-name tables through the exclusive-option diagnostic."""
# SPDX-License-Identifier: GPL-2.0-or-later
import argparse
from hashlib import sha256
from pathlib import Path
import re

from gnulib_getopt_exchange import functions
from prune_private_inlines import POINTER
from test_util_linux_longopt import CANONICAL, HELPER, SOURCE, source
from verify_c_string_sources import census_scanners
from verify_unused_type_rebase import digest, read, write_result

GENERATED = {
    "323712e2c74632dd470634302cf9dd1dec7fb11a31cba5b4faa98f3b02ab37f9",
    "65fbae51ed5ec758023550f17f84a806f46abccfdf71c4f5ca5a46e18bdbae8e",
    "969ea98d17fa974d417fcee96285ab40d64fef1a0eead1239680862c01d89d01",
    "c89c85849c4fc5a7f646414fdf6c660f5b48e9e9fa64800b1be62ca3b9e6855e",
}
CALL = re.compile(rb"\berr_exclusive_options\(\s*\w+,\s*(&raw const (\w+) as \*const option),\s*&\w+,\s*&mut \w+,\s*\)")
LABEL = b"const char *ul_get_longopt(const struct option *, int)"
NULL_FLAG = re.compile(rb"flag:\s*::core::ptr::(?:null_mut::<::core::ffi::c_int>\(\)|null::<::core::ffi::c_int>\(\)\s+as \*mut ::core::ffi::c_int),")


def static_table(data, name, calls):
    pattern = rb"(?ms)^ +static mut " + name + rb": \[option; (\d+)\] = \[(.*?)^ +\];"
    tables = list(re.finditer(pattern, data))
    if len(tables) != 1:
        return None
    size = int(tables[0][1])
    items = re.findall(rb"(?ms)^ +option \{(.*?)^ +\},", tables[0][2])
    if (len(items) != size or not items or not all(NULL_FLAG.search(row) for row in items)
            or b"name: ::core::ptr::null::<::core::ffi::c_char>()" not in items[-1]):
        return None
    # Every other spelling of this function-local static must pass its address
    # as the fourth (const table) argument of a synchronous getopt call.
    addr = rb"&raw const " + name + rb" as \*const option"
    getter = rb"\bgetopt_long(?:_only)?\(\s*\w+,\s*\w+,\s*[^;{}]{1,1700}?,\s*" + addr + rb","
    get_calls = len(re.findall(getter, data))
    if not get_calls or len(re.findall(rb"\b" + name + rb"\b", data)) != 1 + get_calls + calls:
        return None
    return size


def replace_module(data):
    if b"unsafe fn err_exclusive_options<const N: usize>" not in data:
        return None
    spans = [(a, b) for fn, a, b, *_ in functions(data) if fn == "ul_get_longopt"]
    if len(spans) != 1:
        return None
    a, b = spans[0]
    # The preceding exclusive-option pass emits this exact private wrapper.
    # Its only top-level closing brace follows the conflict diagnostic.
    header = b"#[inline]\nunsafe fn err_exclusive_options<const N: usize>("
    if data.count(header) != 1:
        return None
    c = data.index(header)
    end = data.find(b"\n}", c)
    if c < b or end < 0 or not data[c:end].endswith(b"        );\n    }"):
        return None
    d = end + 2
    fingerprint = sha256(data[a:b]).hexdigest()
    if fingerprint not in GENERATED:
        return None
    outside = data[:a] + data[b:c] + data[d:]
    calls = list(CALL.finditer(outside))
    if (not calls or len(re.findall(rb"\berr_exclusive_options\b", outside)) != len(calls)
            or re.search(rb"\bul_get_longopt\b", outside.replace(LABEL, b""))):
        return None
    names = {m[2] for m in calls}
    tables = {n: static_table(outside, n, sum(m[2] == n for m in calls)) for n in names}
    if not all(tables.values()):
        return None
    wrapper = data[c:d]
    if (wrapper.count(b"ul_get_longopt(") != 2 or wrapper.count(b"rustbox_exclusive_option(") != 1
            or wrapper.count(b": *const option,") != 1 or wrapper.count(b"errx(") != 1):
        return None
    wrapper = wrapper.replace(b": *const option,", b": &[option],")
    for local in (b"a", b"b"):
        binding = b"let mut " + local + b": *const ::core::ffi::c_char = ul_get_longopt("
        check = b"if !" + local + b".is_null() {"
        actual = rb"if !" + local + rb"\.is_null\(\) \{(\s*)" + local + rb"(\s*\} else \{)"
        if wrapper.count(binding) != 1 or wrapper.count(check) != 2 or len(re.findall(actual, wrapper)) != 1:
            return None
        wrapper = wrapper.replace(binding, b"let " + local + b" = ul_get_longopt(")
        wrapper = re.sub(actual, rb"if let Some(entry) = " + local + rb" {\1entry.name\2", wrapper)
        wrapper = wrapper.replace(check, b"if " + local + b".is_some() {")
    helper = HELPER.read_bytes().split(b"\n", 1)[1].rstrip()
    padding = data[a:b].count(b"\n") - helper.count(b"\n")
    if padding < 0:
        raise ValueError("unexpected option lookup extent")
    patched = data[:a] + helper + b"\n" * padding + data[b:c] + wrapper + data[d:]
    patched = CALL.sub(lambda m: m[0].replace(m[1], b"&*(&raw const " + m[2] + b")"), patched)
    gain = len(POINTER.findall(data)) - len(POINTER.findall(patched))
    if gain != 6 + len(calls):
        raise ValueError("unexpected pointer gain in borrowed option diagnostics")
    return patched, dict(generated_sha256=fingerprint, tables={n.decode(): v for n, v in tables.items()},
                         calls=len(calls), raw_pointer_types_removed=gain)


def canonical_tables(module, tables):
    relative = Path(module)
    if len(relative.parts) != 3 or relative.parts[0] != "src":
        return None
    path = Path(relative.parent.name.replace("_", "-")) / (relative.stem + ".c")
    c_file = SOURCE.parents[1] / path
    if not c_file.is_file():
        return None
    data = c_file.read_bytes()
    for name in tables:
        declaration = rb"\bstatic\s+const\s+struct\s+option\s+" + name.encode() + rb"\s*\[\s*\]\s*=\s*\{"
        if len(re.findall(declaration, data)) != 1:
            return None
    return dict(file=str(path), sha256=sha256(data).hexdigest())


def substitute(crate, sources):
    source()
    edits, modules = {}, {}
    for name, sha in sources.items():
        data = (crate / name).read_bytes()
        if b"unsafe fn err_exclusive_options<const N: usize>" not in data:
            continue
        if sha256(data).hexdigest() != sha:
            raise ValueError("util-linux option source changed during lookup replay")
        if changed := replace_module(data):
            result, facts = changed
            upstream = canonical_tables(name, facts["tables"])
            if upstream:
                edits[name] = result
                modules[name] = dict(**facts, canonical_table=upstream)
    return edits, dict(modules=modules, helper_sha256=digest(HELPER), canonical_sha256=CANONICAL,
                       raw_pointer_types_removed=sum(r["raw_pointer_types_removed"] for r in modules.values()))


@census_scanners()
def rank(control, selection):
    from build_ffi_cohort import EXCLUSIVE_OPTIONS, LONGOPT, NoReduction, build
    from qualify_ffi_cohort import remaining_passes
    base = read(selection)
    if base["parent_link_sha256"] != digest(control):
        raise ValueError("util-linux option selection belongs to another release")
    rows = {}
    for key in read(control)["source_library_sha256"]:
        if Path(key).parts[2] != "util-linux-2.42.4":
            continue
        parent = base["archives"].get(key, {}).get("pilot")
        order = remaining_passes(parent, [EXCLUSIVE_OPTIONS, LONGOPT])
        if LONGOPT not in order:
            continue
        try:
            row = build(control, key, parent, order)
        except NoReduction:
            continue
        stage = row["ffi_passes"][LONGOPT]
        if stage["facts"]["modules"]:
            rows[key] = stage
    return dict(control_sha256=digest(control), selection_sha256=digest(selection), archives=rows,
                raw_pointer_types_removed=sum(r["facts"]["raw_pointer_types_removed"] for r in rows.values()))


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "selection", "output"):
        cli.add_argument(name, type=Path)
    args = cli.parse_args()
    write_result(args.output, rank(args.control, args.selection))
