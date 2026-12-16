"""Resolve source integer constants before comparing folded call arguments."""
import re
from collections import Counter
from bindings import scalar
from values import check_lean, here


def origin(table, scope, name):
    """Resolve a same-module declaration or an explicit crate or parent import."""
    uses = table.get("$use"+scope+"/"+name)
    if not uses:
        return scope+name
    if len(uses) != 1 or any(r[0] == scope+name for r in table.get("$literal"+name, [])):
        return
    path, = uses[0]
    if path.startswith("super::") and scope:
        parent, sep, _ = scope[:-2].rpartition("::")
        return parent+sep+path[7:]
    if path.startswith("crate::"):
        return path[7:]


def local(text, table, claims):
    emitted = set(re.findall(
        r"^const ((?:\w+::)*\w+): ("+scalar+r") = const (-?\d+)_\2;$", text, re.M))

    maxima = set(re.findall(
        r"^const ((?:\w+::)*\w+): (u(?:8|16|32|64|128|size)) = (?:const \2::MAX;|\{\s+let mut _0: \2;"
        r"\s+bb0: \{\s+_0 = const core::num::<impl \2>::MAX;\s+return;\s+\}\s+\})$", text, re.M))

    def numeric(full, ty, *terms, visited=()):
        if full in visited or len(visited) > 8:
            return
        if not re.fullmatch(scalar, ty):
            return
        width = 64 if ty.endswith("size") else int(ty[1:])
        if len(terms) == 1:
            n, = terms
            parts = full.split("::")
            names = ["::".join(parts[i:]) for i in range(len(parts))]
            if ty.startswith("u") and any((name, ty) in maxima for name in names):
                top = (1 << width) - 1
                if n in ("=$"+ty+"::MAX", str(top)):
                    claims.add(f"2^{width} - 1 = {top}")
                    return "$"+ty+"::MAX"
            if any((name, ty, n) in emitted for name in names):
                return n
            return
        if ty.startswith("i") or len(terms) < 3 or len(terms) > 40:
            return
        scope = full.removesuffix(full.split("::")[-1])
        slots = {}

        def read(arg, types):
            if arg.startswith("$"):
                name = arg[1:]
                src = origin(table, scope, name)
                rows = [r for r in table.get("$literal"+name, []) if r[0] == src]
                if len(rows) != 1 or rows[0][1] not in types:
                    return
                return numeric(*rows[0], visited=(*visited, full))
            return slots.get(arg, arg)

        if (len(terms) == 6 and terms[0] == "!Div" and terms[1].startswith("$")
                and terms[2].isdecimal() and terms[3:] == ("!as_"+ty, "%0", "=%1")):
            n = read(terms[1], ("u32",))
            b = int(terms[2])
            if n and n.isdecimal() and 0 < b < 1 << 32 and (value := int(n)//b) < 1 << width:
                claims.add(f"{b} > 0 ∧ {n} / {b} = {value} ∧ {value} < 2^{width}")
                return str(value)
            return

        pos = 0
        while pos < len(terms)-1:
            op = terms[pos]
            length = 2 if op == "!Not" else 3
            if op not in ("!Mul", "!Shl", "!Sub", "!BitOr", "!Not") or pos+length >= len(terms):
                return
            operands = [read(terms[pos+1], (ty,))]
            if length == 3:
                operands.append(read(terms[pos+2], (ty, "u32") if op == "!Shl" else (ty,)))
            if not all(x and x.isdecimal() and int(x) < 1 << width for x in operands):
                return
            left = int(operands[0])
            right = int(operands[-1])
            guard = ""
            if op == "!Shl":
                if right >= width:
                    return
                value, expr, guard = left << right, f"{left} * 2^{right}", f"{right} < {width} ∧ "
            elif op == "!Sub":
                if left < right:
                    return
                value, expr, guard = left - right, f"{left} - {right}", f"{right} ≤ {left} ∧ "
            elif op == "!Mul":
                value, expr = left * right, f"{left} * {right}"
            elif op == "!BitOr":
                value, expr = left | right, f"{left} ||| {right}"
            else:
                value, expr = (1 << width)-1-left, f"2^{width} - 1 - {left}"
            if value >= 1 << width:
                return
            claims.add(f"{guard}{expr} = {value} ∧ {value} < 2^{width}")
            slots[f"%{len(slots)}"] = str(value)
            pos += length
        if terms[-1] == f"=%{len(slots)-1}":
            return str(value)

    result = {}
    for key, rows in table.items():
        if not key.startswith("$literal"):
            continue
        counts = Counter(row[0] for row in rows)
        for full, ty, *terms in rows:
            if full.startswith(("consts::", "env_common::")):
                ty = {"c_int": "i32", "c_short": "i16", "c_ulong": "u64", "mode_t": "u32"}.get(ty, ty)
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
    if libc:
        lines = (libc.parent.parent/"declarations"/(libc.stem+".rs")).read_text().splitlines()
        if not {"pub use consts::*;", "pub use env_common::*;", "pub type mode_t = u32;"} <= set(lines):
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
            if path.name.startswith("rustbox_primitives-") and src == "rustbox_core" and name.startswith(("acl_xattr::", "dns::QTYPE_")):
                manifest = (here.parents[1]/"applets/primitives/Cargo.toml").read_text()
                if 'rustbox-core = { package = "rustbox-primitive-core", path = "../../engines/primitive-core" }' not in manifest.splitlines():
                    raise ValueError("primitive core dependency alias")
                src = "rustbox_primitive_core"
            if src in crates and (pair := literals[crates[src].name].get("$crate::"+name)):
                result["$"+key[7:]] = ("$"+src+"::"+name, pair[1])
        if path.name.startswith("rust_init-") and libc and "rustbox_init_abi" in crates:
            abi = crates["rustbox_init_abi"]
            source = (abi.parent.parent/"declarations"/(abi.stem+".rs")).read_text()
            if table.get("$aliassyscall") == [["rustbox_init_abi"]]:
                for name in ("SIGTERM", "POLLIN"):
                    pair = literals[libc.name].get("$crate::consts::"+name)
                    if pair and re.search(r"pub use libc::\{[^}]*\b"+name+r"\b", source):
                        result["$crate::syscall::"+name] = "$libc::"+name, pair[1]
        if path.name.startswith("zrip_decode-") and "zrip_core" in crates:
            limit = "$crate::DEFAULT_DECOMPRESS_LIMIT"
            if pair := literals[crates["zrip_core"].name].get(limit):
                result["$zrip_core::DEFAULT_DECOMPRESS_LIMIT"] = "$zrip_core::DEFAULT_DECOMPRESS_LIMIT", pair[1]
        if libc and path != libc:
            for k, (_, n) in literals[libc.name].items():
                if (k.startswith(("$crate::consts::", "$crate::env_common::")) and
                        "$"+k.split("::")[-1] in literals[libc.name]):
                    name = "$libc::"+k.split("::")[-1]
                    result[name] = (name, n)


def validate(arch, out, claims):
    dest = out/(arch+"-folded.lean")
    names = ["prices", "adapt", "endpoints", "hashBound", "descriptor", "decodeTable", "repWindow", "fileKind", "gptLayout"]
    with dest.open("w") as f:
        print((here/"limits.lean.in").read_text(), file=f)
        for i, claim in enumerate(sorted(claims)):
            name = f"constant{i}"
            print(f"theorem {name} : {claim} := by decide +kernel\n#print axioms {name}", file=f)
            names.append(name)
    check_lean(dest, names)


def modes(candidates, hits):
    # File kind tests must consume the masked mode of the stat result.
    for name, field, tag in (("trusted", 1, 16384), ("regular_bytes", 1, 32768),
                             ("same_regular_stdout", 1, 32768), ("read_open", 1, 32768),
                             ("initialize_gpt", 8, 32768), ("close_extra_fds::{closure#0}", 12, 4096)):
        prefix = ">::" if name in ("same_regular_stdout", "read_open", "initialize_gpt") else "fn "
        key, = [k for k in hits if k[0].startswith("rustbox_sys-") and prefix+name+"(" in k[2]]
        branches = candidates[key][0]
        tests = [path[i+1] for path, _ in branches for i, op in enumerate(path)
                 if op == ("BitAnd", [f"%{field}.st_mode", "61440"])]
        if tag == 4096:
            if tests != [("Eq", ["%13", "4096"])]:
                raise ValueError(key)
        elif (any(args != [f"%{field+1}"] for _, args in tests) or
              {op for op, _ in tests} != {f"#case equal {tag}", f"#case other {tag}"}):
            raise ValueError(key)
        if name != "initialize_gpt":
            continue
        success, = [ops for ops, _ in branches if ops[-1][0] == "replace"]
        if (not key[2].endswith("(_1: &LockedDisk, _2: &[u8; 512], _3: &[u8; 512], "
                                "_4: &[u8; 16384], _5: &[u8; 512]) -> Result<(), alloc::string::String> {")
                or success[:6] != [("size", ["arg0"]), ("Lt", ["%0", "34816"]), ("#when false", ["%1"]),
                                   ("size", ["arg0"]), ("Rem", ["%3", "512"]), ("#case equal 0", ["%4"])]
                or success[11:13]+success[15:17] != [
                    ("size", ["arg0"]), ("Sub", ["%11", "16896"]), ("size", ["arg0"]), ("Sub", ["%15", "512"])]
                or [args for op, args in success if op == "replace"] != [
                    ["arg0", off, "$None", "arg"+src] for off, src in
                    (("%12", "3"), ("%16", "4"), ("1024", "3"), ("512", "2"), ("0", "1"))]):
            raise ValueError(key)


def limits(candidates, hits):
    """Tie the bound proofs to the checked paths, including both probability branches."""
    modes(candidates, hits)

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
    length = [("as_usize", ["arg3"]), ("Add", ["%0", "1"]), ("Sub", ["arg2", "arg1"]),
              ("as_usize", ["%2"]), ("Gt", ["%1", "%3"])]
    contracts["rep_match_len"] = ("&[u8], _2: u64, _3: u64, _4: u32", "u32", [
        (length+[("#when false", ["%4"]), ("len", ["arg0"]), ("Sub", ["%6", "%3"]), ("as_u32", ["%7"]),
                 ("min", ["273", "%8"]), ("as_usize", ["%9"]), ("Sub", ["%3", "%1"]),
                 ("match_len_at", ["arg0", "%11", "%3", "%10"])], "%12"),
        (length+[("#when true", ["%4"])], "0")])
    tests = [("#case other 0", ["arg1"]), ("Gt", ["arg1", "12"]), ("#when false", ["%1"]),
             ("len", ["arg0"]), ("Shl", ["1", "arg1"]), ("Lt", ["%3", "%4"])]
    reject = ("Err", ["$DecompressError::BadHuffmanStream"])
    cases = [(tests+[("#when false", ["%5"]), ("Ok", ["()"])], "%7"),
             (tests+[("#when true", ["%5"]), reject], "%7"),
             (tests[:2]+[("#when true", ["%1"]), reject], "%3"),
             ([("#case equal 0", ["arg1"]), reject], "%1")]
    contracts["validate_decode_table"] = ("&[HuffmanDecodeEntry], _2: u8", "Result<(), DecompressError>", cases)
    for width, prime in ((32, "2654435761"), (64, "11400714785074694791")):
        contracts[f"h{width//8}"] = (f"u{width}, _2: u32", "usize", ([
            ("wrapping_mul", ["arg0", prime]), ("Sub", [str(width), "arg1"]),
            ("Shr", ["%0", "%1"]), ("as_usize", ["%2"])], "%3"))
    for name, (args, result, spec) in contracts.items():
        crate = "compcol-" if name.startswith("price") or name == "rep_match_len" else "zrip_encode-"
        if name == "validate_decode_table":
            crate = "zrip_core-"
        key, = [k for k in hits if k[0].startswith(crate) and k[2] == f"fn {name}(_1: {args}) -> {result} {{"]
        if candidates[key][0] != spec:
            raise ValueError(key)


def unpack(arch, out, candidates, hits):
    """Interpret the checked little-endian reads, then compare each limb to a bit slice."""
    key, = [k for k in hits if k[0].startswith("rustbox_fetch-") and
            k[2] == "fn fe_unpack(_1: &[u8; 32]) -> [u64; 5] {"]
    ops, result = candidates[key][0]
    expr = {}
    for i, (op, args) in enumerate(ops):
        ref = "%"+str(i)
        if i < 40:
            word, step = divmod(i, 10)
            if step < 8:
                want = "#index", ["arg0", str(word*8+step)]
            elif step == 8:
                want = "#array", ["%"+str(j) for j in range(i-8, i)]
            else:
                want = "u64::from_le_bytes", ["%"+str(i-1)]
                expr[ref] = f"(x.extractLsb' {word*64} 64)"
            if (op, args) != want:
                raise ValueError(key)
        elif ref == result:
            if op != "#array" or len(args) != 5 or i+1 != len(ops):
                raise ValueError(key)
            limbs = [expr[a] for a in args]
        else:
            a, b = args
            symbol = {"BitAnd": "&&&", "BitOr": "|||", "Shl": "<<<", "Shr": ">>>"}[op]
            if op != "BitOr" and not (b.isdecimal() and int(b) < (2**64 if op == "BitAnd" else 64)):
                raise ValueError(key)
            expr[ref] = f"({expr[a]} {symbol} {expr[b] if op == 'BitOr' else b})"
    dest = out/(arch+"-limbs.lean")
    with dest.open("x") as f:
        print("import Std\nnamespace Checked", file=f)
        print((here/"Words.lean.in").read_text().split("abbrev B :=")[0], file=f)
        for i, limb in enumerate(limbs):
            print(f"theorem limb{i} (x : BitVec 256) : {limb} = (x.extractLsb' {51*i} 51).zeroExtend 64 "
                  f":= by layout 64\n#print axioms limb{i}", file=f)
    check_lean(dest, [f"limb{i}" for i in range(5)])
