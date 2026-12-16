"""Replay finite table constructors, including their bounds assertions."""
import operator
import re
from pathlib import Path
from values import bodies, instructions, check_lean

here = Path(__file__).parent
alphabet = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
binary = {"Le": operator.le, "Lt": operator.lt, "Ne": operator.ne, "Eq": operator.eq,
          "Shr": operator.rshift, "Add": operator.add, "BitAnd": operator.and_, "BitOr": operator.or_}


def replay(graph, wide, seen, ctfe):
    # Rust typing is trusted. Arrays are immutable tuples so copies never share writes.
    regs = {"_1": wide} if wide is not None else {}

    def read(x):
        if x.startswith("const "):
            v = x[6:]
            if m := re.fullmatch(r"(\d+)_(?:u8|usize|i32)", v):
                return int(m[1])
            return {"false": 0, "true": 1, "u8::MAX": 255, "base58::ALPHABET": alphabet, "()": ()}[v]
        prefix, place = x.split(" ", 1)
        if prefix not in ("move", "copy"):
            raise ValueError(x)
        if m := re.fullmatch(r"\((_\d+)\.(\d+): (?:bool|usize)\)", place):
            return regs[m[1]][int(m[2])]
        if m := re.fullmatch(r"(?:(?:\(\*(_\d+)\))|(_\d+))\[(_\d+)\]", place):
            return regs[m[1] or m[2]][regs[m[3]]]
        return regs[place]

    def eval_rhs(x):
        if m := re.fullmatch(r"\[(const \w+(?:::\w+)?); 256\]", x):
            return (read(m[1]),)*256
        if m := re.fullmatch(r"(.+) as (usize|u8) \(IntToInt\)", x):
            return read(m[1]) % (2**64 if m[2] == "usize" else 256)
        if m := re.fullmatch(r"(\w*)\((.+)\)", x):
            args = tuple(map(read, m[2].split(", ")))
            if not m[1]:
                return args
            if m[1] == "Shr" and args[1] >= 64:
                raise ValueError(x)
            return int(binary[m[1]](*args))
        return read(x)

    pc = 0
    for _ in range(256 * len(graph) + 2):
        seen.add(pc)
        *stmts, edge = graph[pc]
        for stmt in stmts:
            if stmt == "ConstEvalCounter;" and ctfe:
                continue
            left, rhs = stmt.removesuffix(";").split(" = ", 1)
            v = eval_rhs(rhs)
            if isinstance(v, int) and not 0 <= v < 2**64:
                raise ValueError(stmt)
            if m := re.fullmatch(r"(_\d+)\[(_\d+)\]", left):
                a, i = list(regs[m[1]]), regs[m[2]]
                a[i] = v
                regs[m[1]] = tuple(a)
            elif re.fullmatch(r"_\d+", left):
                regs[left] = v
            else:
                raise ValueError(stmt)
        if edge == "return;":
            return list(regs["_0"])
        if jump := re.fullmatch(r"goto -> bb(\d+);", edge):
            pc = int(jump[1])
        elif m := re.fullmatch(r"switchInt\((.+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", edge):
            targets = dict(re.findall(r"(\d+): bb(\d+)", m[2]))
            pc = int(targets.get(str(read(m[1])), m[3]))
        elif m := re.fullmatch(r'assert\(move (_\d+), "index out of bounds: [^"]+", const \d+_usize, copy _\d+\)'
                               r' -> \[success: bb(\d+), unwind unreachable\];', edge):
            if regs[m[1]] != 1:
                raise ValueError(edge)
            pc = int(m[2])
        else:
            raise ValueError(edge)
    raise ValueError("constructor exceeded step bound")


def validate(arch, files, out):
    hits, arrays, copies = {}, {}, set()
    name = {"fn prefix_table() -> [bool; 256] {": "prefixes",
            "fn modrm_layout(_1: bool) -> [u8; 256] {": "layout",
            "fn build_decode_table() -> [u8; 256] {": "base58",
            "fn n0_inv(_1: u64) -> u64 {": "inverse"}
    inv = (here/"Inverse.mir.in").read_text().strip().split("\n\n")
    for crate in ("binbun_x86", "rustbox_primitive_core"):
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        if crate == "rustbox_primitive_core" and text.count(
                f'const ALPHABET: &[u8; 58] = const b"{alphabet.decode()}";') != 1:
            raise ValueError("base58 alphabet")
        for pos, sig, body in bodies(text):
            if sig not in name:
                continue
            key = name[sig]
            ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
            if (key, ctfe) in copies or (key in ("layout", "prefixes")) != (crate == "binbun_x86"):
                raise ValueError(sig)
            copies.add((key, ctfe))
            graph = instructions(body)
            if key == "inverse":
                if inv[ctfe] != "\n".join(" ".join(row) for row in graph):
                    raise ValueError(sig)
            else:
                seen = set()
                for wide in ([0, 1] if key == "layout" else [None]):
                    tag = key + (str(wide) if wide is not None else "")
                    values = replay(graph, wide, seen, ctfe)
                    if arrays.setdefault(tag, values) != values:
                        raise ValueError((sig, ctfe))
                if len(seen) != len(graph):
                    raise ValueError((key, set(range(len(graph)))-seen))
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "fixed", key
    if len(hits) != 8:
        raise ValueError(hits)
    lean = (here/"Fixed.lean.in").read_text()
    dest = out/(arch+"-fixed.lean")
    dest.write_text(re.sub(r"@(\w+)@", lambda m: str(arrays[m[1]]), lean))
    check_lean(dest, ["square", "inverse", "prefixes", "layout", "base58"])
    print(arch, len(hits), "finite tables and inverse loops")
    return hits
