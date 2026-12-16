"""A64 decoder selection by operand tag, lane size or transfer width."""
import json
import re
from values import bodies, check_lean, declarations, here, instructions, lookup

mn, va = "Mnemonic", "VectorArrangement"
transfer = f"({mn}, {va})"
wide = f"({va}, {va})"


def specs(types):
    def dense(ty):
        rows = lookup(types, ty)
        if not rows or any(int(row[1]) != i for i, row in enumerate(rows)):
            raise ValueError(ty)
        return [row[0] for row in rows]

    kinds = ["Register" if n == "Reg" else n for n in dense("Operand")]
    if set(kinds) != set(dense("OpKind")) or len(kinds) != 32:
        raise ValueError("operand tags")
    yield "kind", "Operand", "OpKind", 0, dict(enumerate("OpKind::"+n for n in kinds)), "unreachable"
    names = dense(mn)
    narrow = "Xtn Sqxtn Uqxtn Sqxtun".split()
    long = [p+c for p in ("S", "U", "Sqd") for c in ("mlal", "mlsl", "mull")]
    base = long + [p+c for p in ("S", "U") for c in ("addl", "addw", "subl", "subw", "abal", "abdl")]
    for fn, group in (("long_to_2", long), ("narrow_to_2", narrow),
                      ("three_diff_base", base+"Addhn Raddhn Subhn Rsubhn Pmull".split())):
        pairs = [(v+"2", v) if fn == "three_diff_base" else (v, v+"2") for v in group]
        yield fn, mn, mn, 0, {names.index(x): mn+"::"+y for x, y in pairs}, "copy _1"
    for variant in ("ff", "nf"):
        cases = {names.index("Ld1"+w): f"Mnemonic::Ld{variant}1{w}" for w in "b h w d sb sh sw".split()}
        yield variant+"_of", mn, mn, 0, cases, "copy _1"

    def masked(name, ty, outputs):
        return name, "u32", ty, len(outputs)-1, dict(enumerate(outputs[:-1])), outputs[-1]

    yield masked("esize", "u16", [f"{8<<i}_u16" for i in range(4)])
    yield masked("sve_int::va_neon", va, [f"{va}::V{16>>i}{w}" for i,w in enumerate("BHSD")])
    yield masked("pn_register", "Register", [f"Register::P{i+8}" for i in range(8)])
    for op in ("St1", "Stnt1", "Prf"):
        yield masked(op.lower()+"_mnem", mn, [f"Mnemonic::{op}{w}" for w in "bhwd"])
    def pair(i):
        return f"(Mnemonic::Ld{i}r, Mnemonic::Ld{i}r)"
    yield "rep_code", "u8", f"({mn}, {mn})", 0, {i:pair(i) for i in range(1,4)}, pair(4)
    lanes = [va+"::S"+x for x in "bhsd"]
    yield "widen2", "u32", f"Option<{wide}>", 0, {
        i:f"Option::<{wide}>::Some(({lanes[i]}, {lanes[i-1]}))" for i in range(1,4)}, f"Option::<{wide}>::None"
    # For unsigned transfers memory width cannot exceed lane width.
    # Below the diagonal, signed loads use complementary width codes.
    loads, stores, repeat = [], {}, {}
    for i in range(16):
        mem, lane = divmod(i,4)
        signed = mem > lane
        if signed:
            mem, lane = 3-mem, 3-lane
        suffix = ("s" if signed else "")+"bhwd"[mem]
        loads.append(f"(Mnemonic::Ld1{suffix}, {lanes[lane]})")
        key = 4 + i + 4*(i//4)
        repeat[key] = f"Option::<{transfer}>::Some((Mnemonic::Ld1r{suffix}, {lanes[lane]}))"
        if not signed:
            stores[i] = f"Option::<{transfer}>::Some((Mnemonic::St1{suffix}, {lanes[lane]}))"
    yield masked("load_dtype", transfer, loads)
    for name, mask, cases in (("store_dtype", 15, stores), ("ld1r_entry", 0, repeat)):
        yield name, "u32", f"Option<{transfer}>", mask, cases, f"Option::<{transfer}>::None"


def extract(blocks, arg, mask, ctfe):
    first, *rest = blocks
    end = len(rest)
    merged = rest[-2] == [f"_0 = Option::<{transfer}>::Some(move _2);", f"goto -> bb{end};"]
    reg = "_3" if merged else "_2"
    if mask:
        prefix = [f"{reg} = BitAnd(copy _1, const {mask}_u32);"]
        selector = "copy "+reg
    elif arg in (mn, "Operand"):
        prefix, selector = ["_2 = discriminant(_1);"], "move _2"
    else:
        prefix, selector = [], "copy _1"
    if first[:-1] != prefix or rest[-1] != ["return;"]:
        raise ValueError(first)
    m = re.fullmatch(r"switchInt\("+selector+r"\) -> \[(.+), otherwise: bb(\d+)\];", first[-1])
    if not m:
        raise ValueError(first)
    edges = [tuple(map(int, x.split(": bb"))) for x in m[1].split(", ")]
    edges.append((-1,int(m[2])))
    if sorted(b for _, b in edges) != list(range(1,end-merged)):
        raise ValueError(edges)
    values = {}
    for key, bb in edges:
        if key in values or key < -1:
            raise ValueError(edges)
        if blocks[bb] == ["unreachable;"]:
            values[key] = "unreachable"
            continue
        line, jump = blocks[bb]
        some = merged and line.startswith("_2 = ")
        dst = "_2" if some else "_0"
        if jump != f"goto -> bb{end-some};" or not line.startswith(dst+" = ") or not line.endswith(";"):
            raise ValueError(blocks[bb])
        rhs = line[5:-1]
        if rhs != "copy _1" and not ctfe:
            if not rhs.startswith("const "):
                raise ValueError(line)
            rhs = rhs[6:]
        values[key] = f"Option::<{transfer}>::Some({rhs})" if some else rhs
    default = values.pop(-1)
    return values, default


def rows(mapping):
    return "["+", ".join(f"({k}, {json.dumps(v)})" for k,v in sorted(mapping.items()))+"]"


def validate(arch, files, out):
    path, = [f for f in files if f.name.startswith("fARM64-")]
    text = path.read_text()
    types = declarations(out/(arch+".types"))[path.stem]
    pending = {}
    for name, arg, result, mask, cases, default in specs(types):
        method = name == "kind"
        prefix = "operand::<impl at engines/farm64/src/operand.rs:154:1: 154:13>::" if method else ""
        sig = f"fn {prefix}{name}(_1: {arg}) -> {result} {{"
        for copy in range(1+method):
            pending[sig, bool(copy)] = name.split("::")[-1]+("_const" if copy else ""), arg, mask, cases, default
    lean = (here/"ArmSelect.lean.in").read_text()
    hits, proofs = {}, ["selectCase", "selectMask"]
    for pos,sig,body in bodies(text):
        ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
        if (sig,ctfe) not in pending:
            continue
        name,arg,mask,expected,fallback = pending.pop((sig,ctfe))
        actual,other = extract(instructions(body), arg, mask, ctfe)
        if mask:
            key, spec, rule = f"(x &&& {mask})", f"(x % {mask+1})", f"selectMask x {mask.bit_length()}"
        else:
            key, spec, rule = "x", "x", "selectCase x"
        claim = "arm_"+name
        lean += (f'\ntheorem {claim} (x : Nat) : run {key} {json.dumps(other)} {rows(actual)} =\n'
                 f'    (List.lookup {spec} {rows(expected)}).getD {json.dumps(fallback)} := by\n'
                 f'  exact {rule} {json.dumps(fallback)} {rows(expected)}\n#print axioms {claim}\n')
        proofs.append(claim)
        hits[path.name,text.count("\n",0,pos)+1,sig] = "selectors", claim
    if pending or len(hits)!=18:
        raise ValueError(list(pending)[:3])
    dest = out/(arch+"-selectors.lean")
    dest.write_text(lean)
    check_lean(dest, proofs)
    print(arch,len(hits),"A64 result selectors")
    return hits
