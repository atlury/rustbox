"""Byte-slice folds. Check iterator state, tags, operand order and back edges."""
import re
from abi import capture, graph
from values import bodies, check_lean, here, root


def loop(start, arg, result, ptr, first=0):
    i = start
    step = first+2
    return f"""_{i} = <&[u8] as IntoIterator>::into_iter(move _{arg}) =>
_{i+1} = move _{i}; goto -> bb{step};
_{result+1} = &mut _{i+1}; _{result} = <core::slice::Iter<'_, u8> as Iterator>::next(move _{result+1}) =>
_{result+2} = discriminant(_{result}); switchInt(move _{result+2}) -> [0: bb{step+4}, 1: bb{step+3}, otherwise: bb{step+2}];
unreachable;
_{ptr} = no_retag copy ((_{result} as Some).0: &u8); _{result+3} = copy (*_{ptr}); """


def bounds(i, n, target, delta=2):
    return (f'_{i+delta} = Lt(copy _{i}, const {n}_usize); assert(move _{i+delta}, "index out of bounds: the length is {{}} '
            f'but the index is {{}}", const {n}_usize, copy _{i}) -> [success: bb{target}, unwind unreachable];')


def hex_loop(upper):
    arg, start, byte = (1, 5, 10) if upper else (2, 6, 11)
    alloc = "with_capacity(move _3)" if upper else "reserve(copy _1, move _4)"
    head = (f"_{start-1} = PtrMetadata(copy _{arg}); _{start-2} = Mul(move _{start-1}, const 2_usize); "
            f"_{start-3} = Vec::<u8>::{alloc} =>\n"+loop(start, arg, start+2, 25 if upper else 24, 1))
    def push(i, op, mask, target, exit_block=""):
        table = "HEX_UPPER" if upper else "HEX_LOWER"
        borrow = f"_{i-2} = &mut _2; " if upper else ""
        dst = f"move _{i-2}" if upper else "copy _1"
        return (borrow+f"_{i} = const base_encoding::{table}; _{i+2} = {op}(copy _{byte}, const {mask}); "
                f"_{i+1} = move _{i+2} as usize (IntToInt); "+bounds(i+1, 16, target)+"\n"+exit_block+
                f"_{i-1} = copy (*_{i})[_{i+1}]; _{i-2-upper} = Vec::<u8>::push({dst}, move _{i-1}) =>\n")
    done = ("_0 = move _2; " if upper else "")+"return;\n"
    return head+push(14, "Shr", "4_i32", 8, done)+push(20+upper, "BitAnd", "15_u8", 10)+"goto -> bb3;"


escaped = loop(3, 2, 6, 13)+"""switchInt(copy _9) -> [92: bb10, 10: bb9, 13: bb8, otherwise: bb7];
return;
_5 = Vec::<u8>::push(copy _1, move _9) -> [return: bb14, unwind unreachable];
"""
for reg, c, block in ((12, "r", 13), (11, "n", 12), (10, r"\\", 11)):
    escaped += (rf'_{reg} = const b"\\{c}" as &[u8] (PointerCoercion(Unsize, Implicit)); '
                f'_5 = Vec::<u8>::extend_from_slice(copy _1, move _{reg}) -> [return: bb{block}, unwind unreachable];\n')
escaped += "goto -> bb14;\n"*3+"goto -> bb2;"


indent = "_0 = const 0_usize; "+loop(3, 1, 5, 10)+"""_9 = advance_indent(move _0, move _8, copy _2) -> [return: bb7, unwind unreachable];
return;
_0 = move _9; goto -> bb2;"""

fnv = "_8 = const 14695981039346656037_u64; "+loop(2, 1, 4, 14)+"""_10 = <u64 as From<u8>>::from(move _7) -> [return: bb7, unwind unreachable];
_12 = copy _8; _13 = Shr(move _8, const 32_i32); _11 = BitXor(move _12, move _13); _0 = move _11 as usize (IntToInt); return;
_9 = BitXor(move _8, move _10); _8 = core::num::<impl u64>::wrapping_mul(move _9, const 1099511628211_u64) =>
goto -> bb2;"""

hist = ("_0 = [const 0_u32; 13]; "+loop(2, 1, 4, 11)+
        "_9 = <usize as From<u8>>::from(move _7) -> [return: bb7, unwind unreachable];\nreturn;\n"
        "_8 = Rem(move _9, const 13_usize); "+bounds(8, 13, 8)+"\n"
        "_0[_8] = Add(copy _0[_8], const 1_u32); goto -> bb2;")

accept = loop(3, 2, 5, 12)+"_10 = copy _8 as usize (IntToInt); "+bounds(10, 256, 7, 1)+"""
_0 = const true; goto -> bb10;
_9 = copy ((*_1).0: [u8; 256])[_10]; switchInt(copy _9) -> [0: bb8, otherwise: bb9];
_0 = const false; goto -> bb10;
goto -> bb2;
return;"""

sink = "(_1: &mut Vec<u8>, _2: &[u8]) -> ()"
rules = {
    "rustbox_primitive_core": {
        "append_hex_lower"+sink: (hex_loop(False), "hexBuilder"),
        "encode_hex_upper(_1: &[u8]) -> Vec<u8>": (hex_loop(True), "hexBuilder"),
        "append_escaped_filename"+sink: (escaped, "filename")},
    "rustbox_primitives": {"indent_width(_1: &[u8], _2: usize) -> usize": (indent, "indentation")},
    "rustbox_ar": {"hash_name(_1: &[u8]) -> usize": (fnv, "archiveKey")},
    "zrip_core": {
        "weight_histogram(_1: &[u8]) -> [u32; 13]": (hist, "weightCount"),
        "huffman::encode::<impl at engines/zrip-core/src/huffman/encode.rs:17:1: 17:24>::can_encode"
        "(_1: &HuffmanEncodeTable, _2: &[u8]) -> bool": (accept, "encodable")},
}


def verify_loops(arch, files, out, family, rules, names, fields):
    hits = {}
    for crate, methods in rules.items():
        f, = [p for p in files if p.name.startswith(crate+"-") and "fn "+next(iter(methods))+" {" in p.read_text()]
        text = f.read_text()
        fields(crate, text)
        seen = set()
        for pos, sig, body in bodies(text):
            name = sig[3:-2]
            if name not in methods:
                continue
            pattern, proof = methods[name]
            if name in seen or capture(pattern, graph(body)) is None:
                raise ValueError((name, graph(body)))
            hits[f.name, text.count("\n", 0, pos)+1, sig] = family, proof
            seen.add(name)
        if seen != methods.keys():
            raise ValueError((crate, seen))
    proof = out/(arch+"-"+family.replace("_", "-")+".lean")
    proof.write_text((here/(family+".lean.in")).read_text()+"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(proof, names)
    print(arch, len(hits), family, "loop contracts")
    return hits


def validate(arch, files, out):
    def fields(crate, text):
        if crate == "rustbox_primitive_core":
            for name, letters in (("LOWER", "abcdef"), ("UPPER", "ABCDEF")):
                if text.count(f'\nconst HEX_{name}: &[u8; 16] = const b"0123456789{letters}";\n') != 1:
                    raise ValueError(name)
        if crate == "zrip_core":
            source = (root/"engines/zrip-core/src/huffman/encode.rs").read_text()
            if not re.search(r"struct HuffmanEncodeTable \{\s*num_bits: \[u8; MAX_SYMBOL_VALUE \+ 1\],", source):
                raise ValueError("Huffman field")

    names = ["builder", "filename", "hexDigits", "hexBuilder", "encodable", "weightCount",
             "weightBound", "indentation", "nameHash", "archiveKey", "reserveSize"]
    return verify_loops(arch, files, out, "byte_iter", rules, names, fields)
