"""Resolve source integer constants before comparing folded call arguments."""
import re
from collections import Counter
from bindings import scalar
from values import check_lean, here


def local(text, table, claims):
    emitted = set(re.findall(
        r"^const ((?:\w+::)*\w+): ("+scalar+r") = const (\d+)_\2;$", text, re.M))

    def numeric(full, ty, *terms):
        if not re.fullmatch(scalar, ty):
            return
        if len(terms) == 1:
            n, = terms
            parts = full.split("::")
            if any(("::".join(parts[i:]), ty, n) in emitted for i in range(len(parts))):
                return n
            return
        if ty.startswith("i") or len(terms) not in (4, 7) or terms[-1] != f"=%{len(terms)//3-1}":
            return
        width = 64 if ty == "usize" else int(ty[1:])
        value = 0
        for i in range(0, len(terms)-1, 3):
            op, a, b = terms[i:i+3]
            if i:
                if a != "%0":
                    return
                a = str(value)
            if b.startswith("$"):
                rows = table.get("$literal"+b[1:])
                if not rows or len(rows) != 1 or len(rows[0]) != 3 or rows[0][1] != "u32":
                    return
                b = numeric(*rows[0])
            if not b or not a.isdigit() or not b.isdigit() or op not in ("!Mul", "!Shl"):
                return
            left, right = int(a), int(b)
            if op == "!Shl" and right >= width:
                return
            value = left << right if op == "!Shl" else left * right
            if max(left, right, value) >= 1 << width:
                return
            expr = f"{left} * 2^{right}" if op == "!Shl" else f"{left} * {right}"
            guard = f"{right} < {width} ∧ " if op == "!Shl" else ""
            claims.add(f"{guard}{expr} = {value} ∧ {value} < 2^{width}")
        return str(value)

    result = {}
    for key, rows in table.items():
        if not key.startswith("$literal"):
            continue
        counts = Counter(row[0] for row in rows)
        for full, ty, *terms in rows:
            if ty in ("c_int", "c_ulong") and full.startswith("consts::"):
                ty = "i32" if ty == "c_int" else "u64"
            n = numeric(full, ty, *terms)
            if n and counts[full] == 1:
                result["$"+full] = result["$crate::"+full] = ("$"+full, n)
                if len(rows) == 1:
                    result["$"+key[8:]] = ("$"+full, n)
    return result


def imports(files, tables, literals):
    counts = Counter(f.name.split("-")[0] for f in files)
    crates = {f.name.split("-")[0]: f for f in files if counts[f.name.split("-")[0]] == 1}
    libc = crates.get("libc")
    if libc and "pub use consts::*;" not in (libc.parent.parent/"declarations"/(libc.stem+".rs")).read_text().splitlines():
        raise ValueError("libc constant exports")
    for path in files:
        table, result = tables[path.stem], literals[path.name]
        for key, rows in table.items():
            if not key.startswith("$import") or "$literal"+key[7:] in table:
                continue
            names = {r for r, in rows}
            if len(names) != 1:
                continue
            src, _, name = names.pop().partition("::")
            if path.name.startswith("rustbox_primitives-") and src == "rustbox_core" and name.startswith("acl_xattr::"):
                manifest = (here.parents[1]/"applets/primitives/Cargo.toml").read_text()
                if 'rustbox-core = { package = "rustbox-primitive-core", path = "../../engines/primitive-core" }' not in manifest.splitlines():
                    raise ValueError("primitive core dependency alias")
                src = "rustbox_primitive_core"
            if src in crates and (pair := literals[crates[src].name].get("$crate::"+name)):
                result["$"+key[7:]] = ("$"+src+"::"+name, pair[1])
        if libc and path != libc:
            for k, (_, n) in literals[libc.name].items():
                if k.startswith("$crate::consts::"):
                    name = k.replace("$crate::consts::", "$libc::")
                    result[name] = (name, n)


def validate(arch, out, claims):
    dest = out/(arch+"-folded.lean")
    names = ["prices", "adapt", "endpoints", "hashBound", "descriptor"]
    with dest.open("w") as f:
        print((here/"limits.lean.in").read_text(), file=f)
        for i, claim in enumerate(sorted(claims)):
            name = f"constant{i}"
            print(f"theorem {name} : {claim} := by decide +kernel\n#print axioms {name}", file=f)
            names.append(name)
    check_lean(dest, names)


def limits(candidates, hits):
    """Tie the bound proofs to the checked paths, including both probability branches."""
    def price(test=None, complement=False):
        calls = [] if not test else [("#case "+test+" 0", ["arg2"])]
        calls.append(("as_u32", ["arg1"]))
        if complement:
            calls.append(("Sub", ["2048", f"%{len(calls)-1}"]))
        for op, lhs, rhs in (("Shr", [], ["4"]), ("as_usize", [], []), ("#index", ["arg0"], [])):
            calls.append((op, lhs+[f"%{len(calls)-1}"]+rhs))
        return calls, f"%{len(calls)-1}"

    contracts = {
        "price_bit": ("&[u32; 128], _2: u16, _3: u32", "u32", [price("other", True), price("equal")]),
        "price_bit0": ("&[u32; 128], _2: u16", "u32", price()),
        "price_bit1": ("&[u32; 128], _2: u16", "u32", price(complement=True)),
        "window_descriptor_for_log": ("u32", "u8", ([
            ("clamp", ["arg0", "10", "27"]), ("Sub", ["%0", "10"]), ("as_u8", ["%1"]), ("Shl", ["%2", "3"])], "%3")),
    }
    for width, prime in ((32, "2654435761"), (64, "11400714785074694791")):
        contracts[f"h{width//8}"] = (f"u{width}, _2: u32", "usize", ([
            ("wrapping_mul", ["arg0", prime]), ("Sub", [str(width), "arg1"]),
            ("Shr", ["%0", "%1"]), ("as_usize", ["%2"])], "%3"))
    for name, (args, result, spec) in contracts.items():
        crate = "compcol-" if name.startswith("price") else "zrip_encode-"
        key, = [k for k in hits if k[0].startswith(crate) and k[2] == f"fn {name}(_1: {args}) -> {result} {{"]
        if candidates[key][0] != spec:
            raise ValueError(key)
