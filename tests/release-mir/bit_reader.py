"""Match complete release graphs for the little-endian DEFLATE bit queue.

Use natural numbers under the bounds in the Lean file. Trust valid Rust
references, zero extension and u64::unbounded_shr (zero beyond the word).
"""
import re
from values import bodies, check_lean, declarations, here, instructions

acc, count = "((*_1).0: u64)", "((*_1).1: u32)"
mut = "_1: &mut bits::BitReader"
end = " -> [return: bb1, unwind unreachable];"
jump = "goto -> bb3;"
ret = "return;"


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("compcol-")]
    if declarations(out / (arch+".types"))[path.stem]["bits::BitReader"] != [["named acc nbits"]]:
        raise ValueError("BitReader layout")
    text = path.read_text()
    defs = [(i, s, instructions(body)) for i, s, body in bodies(text)
            if s.startswith("fn bits::<impl at engines/compcol/src/bits.rs:") and
            not text[:i].endswith("// MIR FOR CTFE\n")]
    hits, args = {}, {}

    def take(name, params, result, proof, graph):
        (i, sig, actual), = [d for d in defs if d[1].endswith(f"::{name}({params}) -> {result} {{")]
        # All blocks, operands and call edges must match. Bind the named
        # width, alignment and byte-count literals to the Lean statements.
        pattern = re.sub(r"@(\w+)@", r"(?P<\1>[0-9]+)", re.escape(str(graph)))
        m = re.fullmatch(pattern, str(actual))
        if not m:
            raise ValueError(("bit reader graph", name, actual))
        args.update(m.groupdict())
        hits[path.name, text.count("\n", 0, i)+1, sig] = "bit_reader", proof

    take("new", "", "bits::BitReader", "empty",
         [["_0 = const bits::BitReader {{ acc: 0_u64, nbits: 0_u32 }};", ret]])
    take("reset", mut, "()", "empty",
         [[f"{acc} = const 0_u64;", f"{count} = const 0_u32;", ret]])
    take("feed", mut+", _2: u8", "()", "append",
         [["_4 = copy _2 as u64 (IntToInt);", f"_5 = copy {count};", "_3 = Shl(move _4, move _5);",
           f"{acc} = BitOr(copy {acc}, move _3);", f"{count} = Add(copy {count}, const 8_u32);", ret]])
    take("peek", "_1: &bits::BitReader, _2: u32", "u64", "readBits",
         [["switchInt(copy _2) -> [@peek@: bb1, otherwise: bb2];"], [f"_0 = copy {acc};", jump],
          [f"_3 = copy {acc};", "_5 = Shl(const 1_u64, copy _2);", "_4 = Sub(move _5, const 1_u64);",
           "_0 = BitAnd(move _3, move _4);", jump], [ret]])
    take("drop_bits", mut+", _2: u32", "()", "consume",
         [[f"_4 = copy {acc};", "_3 = core::num::<impl u64>::unbounded_shr(move _4, copy _2)"+end],
          [f"{acc} = move _3;", f"{count} = Sub(copy {count}, copy _2);", ret]])
    take("align_to_byte", mut, "()", "align",
         [[f"_3 = copy {count};", "_2 = BitAnd(move _3, const @align_to_byte@_u32);",
           "_4 = bits::BitReader::drop_bits(move _1, move _2)"+end], [ret]])
    take("unfeed_whole_bytes", mut, "u32", "unfeed",
         [[f"_2 = copy {count};", "_0 = Div(move _2, const @divisor@_u32);",
           f"{count} = Rem(copy {count}, const @remainder@_u32);", f"_5 = copy {count};",
           "_4 = Shl(const 1_u64, move _5);", "_3 = Sub(move _4, const 1_u64);",
           f"{acc} = BitAnd(copy {acc}, move _3);", ret]])
    take("set_parts", mut+", _2: u64, _3: u32", "()", "restoreBits",
         [["_5 = Ge(copy _3, const @set_parts@_u32);", "switchInt(move _5) -> [0: bb2, otherwise: bb1];"],
          ["_4 = copy _2;", jump], ["_7 = Shl(const 1_u64, copy _3);", "_6 = Sub(move _7, const 1_u64);",
           "_4 = BitAnd(copy _2, move _6);", jump], [f"{acc} = move _4;", f"{count} = copy _3;", ret]])
    src = (here / "bit_reader.lean.in").read_text()
    for key, val in args.items():
        src = src.replace("@"+key+"@", val)
    names = [*dict.fromkeys(proof for _, proof in hits.values()), "safeShifts", "wrappedPeek", "wrappedDrop"]
    dest = out / (arch+"-bit-reader.lean")
    dest.write_text(src + "".join(f"#print axioms Checked.{name}\n" for name in names))
    check_lean(dest, names)
    return hits
