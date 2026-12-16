"""Check the ordinal tables behind m4 builtin and checksum tag lookup."""
from pathlib import Path
import re

from abi import graph
from values import bodies, check_lean, declarations

here = Path(__file__).parent
algorithms = "BSD SYSV CRC CRC32B MD5 SHA1 SHA224 SHA256 SHA384 SHA512 SHA2 SHA3 BLAKE2b SM3".split()
widths = [16, 16, 32, 32, 128, 160, 224, 256, 384, 512, 0, 0, 512, 256]


def array(items, start, borrowed=False):
    ops, slots = [], []
    for item in items:
        slots.append(f"move _{start}")
        init = item(start)
        ops.extend(f"_{start+offset} = {expr};" for offset, expr in init)
        start += len(init)
    ops.append(("_1" if borrowed else "_0")+" = ["+", ".join(slots)+"];")
    if borrowed:
        ops.append("_0 = &_1;")
    return " ".join([*ops, "return;"])


def word(name, pair=False):
    def init(i):
        j = i+int(pair)
        return [(2+int(pair), f'const b"{name}"'), (1+int(pair), f"&(*_{j+2})"),
                (int(pair), f"move _{j+1} as &[u8] (PointerCoercion(Unsize, Implicit))")] + (
                [(4, "DigestAlg::"+name.capitalize()), (0, f"(move _{j}, move _{i+4})")] if pair else [])
    return init


def constants(table, text):
    def require(label, expected):
        body, = re.findall(r"^const "+label+r": [^\n]+ = \{\n(.*?)^}", text, re.M | re.S)
        if graph(body) != expected:
            raise ValueError(label)

    tags = table["ports::cksum::DigestAlg"]
    if tags != [[s.capitalize(), str(i), "unit"] for i, s in enumerate(algorithms)]:
        raise ValueError("digest order")
    require("ALG_BITS", "_0 = ["+", ".join(f"const {n}_usize" for n in widths)+"]; return;")
    require("TAG_NAMES", array(map(word, algorithms), 1))
    require("ALG_ENTRIES", array([word(s.lower(), True) for s in algorithms], 1))
    require(r"algorithm_from_tag::promoted\[0\]", "_1 = const ports::cksum::TAG_NAMES; _0 = &_1; return;")
    variants = table["m4::Builtin"]
    if len(variants) != 45 or any(row[1:] != [str(i), "unit"] for i, row in enumerate(variants)):
        raise ValueError("builtin order")
    names = [f"__{v.lower()}__" if v in ("File", "Line", "Program") else v.lower() for v, _, _ in variants]
    for head, path, ty, reg, init in [
        ("NAMES", "name::NAMES", "&[u8]", 139, map(word, names)),
        ("m4::<impl at [^>]+>::ALL", "ALL", "m4::Builtin", 49,
         [lambda i, v=v: [(0, "Builtin::"+v)] for v, _, _ in variants])
    ]:
        require(head, f"_{reg} = const m4::Builtin::{path}::promoted[0]; _2 = &(*_{reg}); _1 = &(*_2); "
                      f"_0 = move _1 as &[{ty}] (PointerCoercion(Unsize, Implicit)); return;")
        require(head+r"::promoted\[0\]", array(init, 2, True))
    return names


def validate(arch, files, out):
    table = declarations(out/(arch+".types"))
    path, = [p for p in files if p.name.startswith("rustbox_primitives-") and "m4::Builtin" in table[p.stem]]
    text = path.read_text()
    names = constants(table[path.stem], text)
    pending = dict(row.split("\n", 1) for row in (here/"Names.mir.in").read_text().strip().split("\n\n"))
    hits = {}
    pos0, line = 0, 1
    for pos, sig, body in bodies(text):
        if sig not in pending:
            continue
        if graph(body) != pending.pop(sig):
            raise ValueError(sig)
        if sig.startswith(("fn algorithm_from_tag::{closure#0}", "fn algorithm_from_tag::{closure#1}")):
            continue  # already checked
        line += text.count("\n", pos0, pos)
        pos0 = pos
        name = "builtinNames" if sig.startswith("fn m4::") else "digestNames"
        if sig.startswith("fn algorithm_bits("):
            name = "digestBits"
        hits[path.name, line, sig] = "names", name
    if pending or len(hits) != 7:
        raise ValueError(pending.keys())
    source = (here/"Names.lean.in").read_text()
    params = {"builtin": [list(s.encode()) for s in names], "digest": [list(s.encode()) for s in algorithms],
              "widths": widths}
    dest = out/(arch+"-names.lean")
    dest.write_text(re.sub(r"@(\w+)@", lambda m: str(params[m[1]]), source))
    check_lean(dest, ["nameIndex", "boundScan", "tagIndex", "builtinNames", "digestNames", "digestBits"])
    print(arch, len(hits), "builtin and checksum name lookups")
    return hits
