"""Bind complete release loops to the transitions in emission.lean.in.

Each row is a single block, including its terminator. Ignore impl spans and
StorageLive/Dead markers. Calls use their returning contracts.
"""
import re
from values import bodies, check_lean, declarations, here, instructions


def ret(n):
    return f" -> [return: bb{n}, unwind unreachable];"


def iterator(ty, effect):
    # Range and slice iterators have a common Next/Some/None control graph.
    if ty == "i32":
        start = ("_2 = <core::ops::Range<i32> as IntoIterator>::into_iter("
                 "const core::ops::Range::<i32> {{ start: 0_i32, end: 5_i32 }})")
        it, i = "core::ops::Range<i32>", 2
    else:
        start = f"_3 = <&[{ty}] as IntoIterator>::into_iter(move _2)"
        it, i = f"core::slice::Iter<'_, {ty}>", 3
    j = i + 1 + (ty == "&[u8]")
    return (start + ret(1), f"_{i+1} = move _{i}; goto -> bb2;",
            f"_{j+2} = &mut _{i+1}; _{j+1} = <{it} as Iterator>::next(move _{j+2})" + ret(3),
            f"_{j+3} = discriminant(_{j+1}); switchInt(move _{j+3}) -> [0: bb6, 1: bb5, otherwise: bb4];",
            "unreachable;", effect + ret(7), "return;", "goto -> bb2;")


def bytes_to(call):
    return iterator("u8", "_10 = no_retag copy ((_5 as Some).0: &u8); _8 = copy (*_10); "
                    f"_9 = {call}(copy _1, move _8)")


contracts = {
    ("compcol", "get_dist_slot(_1: u32) -> u32"): ("distanceSlot", (
        "_2 = Lt(copy _1, const 4_u32); switchInt(move _2) -> [0: bb2, otherwise: bb1];",
        "_0 = copy _1; goto -> bb4;",
        "_4 = core::num::<impl u32>::leading_zeros(copy _1)" + ret(3),
        "_3 = Sub(const 31_u32, move _4); _5 = Mul(const 2_u32, copy _3); _8 = Sub(copy _3, const 1_u32); "
        "_7 = Shr(copy _1, move _8); _6 = BitAnd(move _7, const 1_u32); _0 = Add(move _5, move _6); goto -> bb4;",
        "return;")),
    ("compcol", "varint_encode(_1: u64, _2: &mut Vec<u8>) -> ()"): ("xzVarint", (
        "goto -> bb1;",
        "_4 = copy _1; _3 = Ge(move _4, const 128_u64); switchInt(move _3) -> [0: bb4, otherwise: bb2];",
        "_9 = copy _1; _8 = BitAnd(move _9, const 127_u64); _7 = move _8 as u8 (IntToInt); "
        "_6 = BitOr(move _7, const 128_u8); _5 = Vec::<u8>::push(copy _2, move _6)" + ret(3),
        "_1 = Shr(copy _1, const 7_i32); goto -> bb1;",
        "_11 = move _1 as u8 (IntToInt); _10 = Vec::<u8>::push(move _2, move _11)" + ret(5), "return;")),
    ("compcol", "deflate::encoder::window_bits(_1: &deflate::encoder::EncoderConfig) -> u8"): ("windowBits", (
        "_3 = copy ((*_1).1: usize); _2 = <usize as Ord>::clamp(move _3, const 1_usize, const 32768_usize)" + ret(1),
        "_0 = const 9_u8; goto -> bb2;",
        "_6 = copy _0; _5 = Shl(const 1_usize, move _6); _4 = Lt(move _5, copy _2); "
        "switchInt(move _4) -> [0: bb4, otherwise: bb3];",
        "_0 = Add(copy _0, const 1_u8); goto -> bb2;", "return;")),
    ("compcol", "deflate::encoder::flush_bytes(_1: &mut deflate::encoder::BitWriter, _2: &mut Vec<u8>) -> ()"):
        ("flushBytes", ("goto -> bb1;",
         "_4 = copy ((*_1).1: u32); _3 = Ge(move _4, const 8_u32); switchInt(move _3) -> [0: bb4, otherwise: bb2];",
         "_7 = copy ((*_1).0: u64); _6 = move _7 as u8 (IntToInt); _5 = Vec::<u8>::push(copy _2, move _6)" + ret(3),
         "((*_1).0: u64) = Shr(copy ((*_1).0: u64), const 8_i32); "
         "((*_1).1: u32) = Sub(copy ((*_1).1: u32), const 8_u32); goto -> bb1;", "return;")),
    ("compcol", "engine::encode_direct_bits(_1: &mut RangeEncoder, _2: u32, _3: u32) -> ()"): ("directBits", (
        "goto -> bb1;",
        "_5 = copy _3; _4 = Gt(move _5, const 0_u32); switchInt(move _4) -> [0: bb4, otherwise: bb2];",
        "_3 = Sub(copy _3, const 1_u32); _9 = copy _3; _8 = Shr(copy _2, move _9); "
        "_7 = BitAnd(move _8, const 1_u32); _6 = RangeEncoder::encode_direct_bit(copy _1, move _7)" + ret(3),
        "goto -> bb1;", "return;")),
    ("compcol", "engine::flush(_1: &mut RangeEncoder) -> ()"):
        ("rangeFlush", iterator("i32", "_7 = RangeEncoder::shift_low(copy _1)")),
    ("rustbox_bc", "emit_str(_1: &mut BcVm, _2: &[u8]) -> ()"): ("emitAll", bytes_to("BcVm::emit_char")),
    ("zrip_core", "writer::write_bytes(_1: &mut BitWriter, _2: &[u8]) -> ()"):
        ("emitAll", bytes_to("BitWriter::write_byte")),
    ("rustbox_primitives", "ssh::fields(_1: &mut alloc::vec::Vec<u8>, _2: &[&[u8]]) -> ()"):
        ("emitAll", iterator("&[u8]", "_9 = copy ((_6 as Some).0: &&[u8]); _10 = no_retag copy (*_9); "
                            "_5 = ssh::put(copy _1, move _10)")),
    ("rustbox_sedes", "script::in_nonblank(_1: &mut Rd<'_>) -> i32"): ("readNonblank", (
        "goto -> bb1;", "_0 = Rd::<'_>::inchar(copy _1)" + ret(2),
        "switchInt(copy _0) -> [32: bb5, otherwise: bb3];",
        "switchInt(copy _0) -> [9: bb5, otherwise: bb4];", "return;", "goto -> bb1;")),
}


# Both case conversions zip an equal-length mutable prefix and input.
for case in ("lower", "upper"):
    zip_ty = "Zip<core::slice::IterMut<'_, u8>, core::slice::Iter<'_, u8>>"
    contracts["rustbox_primitive_core", case+"32(_1: &[u8], _2: &mut [u8; 32]) -> &[u8]"] = "case32", (
        "_4 = PtrMetadata(copy _1); _3 = Gt(copy _4, const 32_usize); switchInt(move _3) -> [0: bb2, otherwise: bb1];",
        '_0 = const b"" as &[u8] (PointerCoercion(Unsize, Implicit)); goto -> bb14;',
        "_9 = RangeTo::<usize> { end: copy _4 }; _8 = <[u8; 32] as IndexMut<RangeTo<usize>>>::index_mut(copy _2, copy _9)" + ret(3),
        "_7 = core::slice::<impl [u8]>::iter_mut(move _8)" + ret(4),
        "_6 = <core::slice::IterMut<'_, u8> as Iterator>::zip::<&[u8]>(move _7, move _1)" + ret(5),
        f"_5 = <{zip_ty} as IntoIterator>::into_iter(move _6)" + ret(6),
        "_10 = move _5; goto -> bb7;",
        f"_12 = &mut _10; _11 = <{zip_ty} as Iterator>::next(move _12)" + ret(8),
        "_13 = discriminant(_11); switchInt(move _13) -> [0: bb11, 1: bb10, otherwise: bb9];", "unreachable;",
        "_14 = copy (((_11 as Some).0: (&mut u8, &u8)).0: &mut u8); "
        "_19 = no_retag copy (((_11 as Some).0: (&mut u8, &u8)).1: &u8); _15 = copy (*_19); "
        f"_17 = &_15; _16 = core::num::<impl u8>::to_ascii_{case}case(move _17)" + ret(12),
        "_18 = &(*_2); _0 = <[u8; 32] as Index<RangeTo<usize>>>::index(move _18, move _9)" + ret(13),
        "(*_14) = move _16; goto -> bb7;", "goto -> bb14;", "return;")


def validate(arch, files, out):
    seen, claims = set(), {}
    decl = declarations(out / (arch + ".types"))
    for path in files:
        crate = path.stem.split("-")[0]
        if crate not in {c for c, _ in contracts}:
            continue
        if crate == "compcol":
            for name, fields in (("EncoderConfig", "level max_distance strategy mem_level"), ("BitWriter", "acc nbits")):
                if decl[path.stem]["deflate::encoder::" + name] != [["named " + fields]]:
                    raise ValueError(("emission field order", name))
        src = path.read_text()
        for pos, sig, body in bodies(src):
            key = crate, re.sub(r"<impl at [^>]+>::", "", sig[3:-2])
            if key not in contracts:
                continue
            theorem, expected = contracts[key]
            graph = tuple(" ".join(block) for block in instructions(body))
            if key in seen or graph != expected:
                raise ValueError(("emission graph", sig, graph))
            seen.add(key)
            claims[path.name, src.count("\n", 0, pos)+1, sig] = ("emission", theorem)
    if seen != contracts.keys():
        raise ValueError(("missing emission graphs", contracts.keys() - seen))
    names = sorted({name for _, name in claims.values()})
    dest = out / (arch + "-emission.lean")
    dest.write_text((here / "emission.lean.in").read_text() + "".join(f"#print axioms {n}\n" for n in names))
    check_lean(dest, names)
    return claims
