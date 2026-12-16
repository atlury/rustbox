"""One hex accumulator for a DNS word, a jq prefix and a committing JSON cursor."""
import re
from byte_iter import loop, verify_loops
from values import root


def hex_step(offset, cursor, acc, next_block, done):
    # The cursor has one more temporary and commits after the slice call.
    last = 20+offset+cursor
    test = """_17 = Le(const 48_u8, copy _11); switchInt(move _17) -> [0: bb12, otherwise: bb18];
@done@
_0 = const Option::<u16>::None; goto -> @last@;
_12 = Sub(copy _11, const 48_u8); goto -> bb19;
_15 = Le(const 97_u8, copy _11); switchInt(move _15) -> [0: bb14, otherwise: bb17];
_19 = Sub(copy _11, const 97_u8); _12 = Add(move _19, const 10_u8); goto -> bb19;
_13 = Le(const 65_u8, copy _11); switchInt(move _13) -> [0: bb10, otherwise: bb16];
_20 = Sub(copy _11, const 65_u8); _12 = Add(move _20, const 10_u8); goto -> bb19;
_14 = Le(copy _11, const 70_u8); switchInt(move _14) -> [0: bb10, otherwise: bb15];
_16 = Le(copy _11, const 102_u8); switchInt(move _16) -> [0: bb14, otherwise: bb13];
_18 = Le(copy _11, const 57_u8); switchInt(move _18) -> [0: bb12, otherwise: bb11];
_21 = Shl(move @acc@, const 4_i32); _22 = move _12 as u16 (IntToInt); @acc@ = BitOr(move _21, move _22); goto -> @next@;
"""
    test = re.sub(r"bb(\d+)", lambda m: "bb"+str(int(m[1])+offset), test)
    if cursor:
        test = re.sub(r"_(1\d|2\d)\b", lambda m: "_"+str(int(m[1])+1), test)
    success = f"_0 = Option::<u16>::Some(move _{acc}); goto -> bb{last};"
    test = test.replace("@done@", done or success).replace("@acc@", "_"+str(acc))
    test = test.replace("@next@", "bb"+str(next_block)).replace("@last@", "bb"+str(last))
    return test+("((*_1).0: &[u8]) = copy _24; "+success+"\n" if cursor else "")+"return;"


dns = """_2 = core::slice::<impl [u8]>::is_empty(copy _1) =>
switchInt(move _2) -> [0: bb2, otherwise: bb4];
_4 = PtrMetadata(copy _1); _3 = Gt(move _4, const 4_usize); switchInt(move _3) -> [0: bb5, otherwise: bb3];
goto -> bb4;
_0 = const Option::<u16>::None; goto -> bb22;
_5 = const 0_u16; """+loop(6, 1, 8, 23, 5)+hex_step(2, False, 5, 7, "")

jq = """_3 = PtrMetadata(copy _1); _2 = Lt(move _3, const 4_usize); switchInt(move _2) -> [0: bb2, otherwise: bb1];
_0 = const Option::<u16>::None; goto -> bb20;
_4 = const 0_u16; _6 = <[u8] as Index<RangeTo<usize>>>::index(move _1, const RangeTo::<usize> {{ end: 4_usize }}) =>
_5 = <&[u8] as IntoIterator>::into_iter(move _6) =>
_7 = move _5; goto -> bb5;
_9 = &mut _7; _8 = <core::slice::Iter<'_, u8> as Iterator>::next(move _9) =>
_10 = discriminant(_8); switchInt(move _10) -> [0: bb9, 1: bb8, otherwise: bb7];
unreachable;
_23 = no_retag copy ((_8 as Some).0: &u8); _11 = copy (*_23); """+hex_step(0, False, 4, 5, "")

commit = ("_27 = no_retag copy ((*_1).0: &[u8]); _24 = <[u8] as Index<core::ops::RangeFrom<usize>>>::"
          "index(move _27, const core::ops::RangeFrom::<usize> {{ start: 4_usize }}) -> [return: bb22, unwind unreachable];")
lexer = """_25 = no_retag copy ((*_1).0: &[u8]); _3 = core::slice::<impl [u8]>::get::<RangeTo<usize>>(move _25, const RangeTo::<usize> {{ end: 4_usize }}) =>
_2 = <Option<&[u8]> as Try>::branch(move _3) =>
_4 = discriminant(_2); switchInt(move _4) -> [0: bb4, 1: bb5, otherwise: bb3];
unreachable;
_5 = copy ((_2 as Continue).0: &[u8]); _6 = const 0_u16; _7 = <&[u8] as IntoIterator>::into_iter(move _5) -> [return: bb7, unwind unreachable];
_0 = <Option<u16> as FromResidual<Option<Infallible>>>::from_residual(const Option::<Infallible>::None) =>
goto -> bb23;
_8 = move _7; goto -> bb8;
_10 = &mut _8; _9 = <core::slice::Iter<'_, u8> as Iterator>::next(move _10) =>
_11 = discriminant(_9); switchInt(move _11) -> [0: bb11, 1: bb10, otherwise: bb3];
_26 = no_retag copy ((_9 as Some).0: &u8); _12 = copy (*_26); """+hex_step(2, True, 6, 8, commit)

cron = """_2 = core::slice::<impl [u8]>::is_empty(copy _1) =>
switchInt(move _2) -> [0: bb3, otherwise: bb2];
_0 = const Option::<u8>::None; goto -> bb18;
_11 = const 0_u16; """+loop(3, 1, 5, 16, 3)+"""_10 = &_8; _9 = core::num::<impl u8>::is_ascii_digit(move _10) -> [return: bb10, unwind unreachable];
_15 = <u8 as TryFrom<u16>>::try_from(move _11) -> [return: bb16, unwind unreachable];
switchInt(move _9) -> [0: bb12, otherwise: bb11];
_12 = core::num::<impl u16>::saturating_mul(move _11, const 10_u16) -> [return: bb13, unwind unreachable];
_0 = const Option::<u8>::None; goto -> bb18;
_14 = Sub(copy _8, const 48_u8); _13 = <u16 as From<u8>>::from(move _14) =>
_11 = core::num::<impl u16>::saturating_add(move _12, move _13) =>
goto -> bb5;
_0 = Result::<u8, TryFromIntError>::ok(move _15) =>
goto -> bb18;
return;"""

rules = {
    "rustbox_jq": {"decode_hex4(_1: &[u8]) -> Option<u16>": (jq, "jsonWord"),
                   "value::<impl at applets/jq/src/value.rs:296:1: 296:23>::parse_hex4(_1: &mut JsonLexer<'_>) -> Option<u16>": (lexer, "jsonWord")},
    "rustbox_primitive_core": {"parse_hex_u16(_1: &[u8]) -> Option<u16>": (dns, "dnsWord")},
    "rustbox_init_core": {"parse_num(_1: &[u8]) -> Option<u8>": (cron, "cron")},
}


def validate(arch, files, out):
    def fields(crate, text):
        if crate == "rustbox_jq" and "struct JsonLexer<'a> {\n    s: &'a [u8]," not in (
                root/"applets/jq/src/value.rs").read_text():
            raise ValueError("JSON cursor")

    names = ["hexBound", "cursor", "cron", "hexRange", "dnsWord", "jsonWord"]
    return verify_loops(arch, files, out, "radix", rules, names, fields)
