"""Read both edges and the consumed slice of bounded byte trimming loops."""
import re
from abi import capture, graph
from values import bodies, check_lean, here

index = "<[u8] as Index<RangeTo<usize>>>::index"
space = "core::num::<impl u8>::is_ascii_whitespace"
vec = "alloc::vec::Vec::<u8>"


def tail(slash):
    # The index is checked against the original length before the read.
    n, end = (6, 7) if slash else (7, 8)
    test = ("_5 = copy (*_1)[_6]; switchInt(copy _5) -> [47: bb4, otherwise: bb5];" if slash else
            f"_6 = &(*_1)[_7]; _5 = {space}(move _6) =>\nswitchInt(move _5) -> [0: bb6, otherwise: bb5];")
    return f"""_2 = PtrMetadata(copy _1); goto -> bb1;
_4 = copy _2; _3 = Gt(move _4, const {int(slash)}_usize); switchInt(move _3) -> [0: bb{end-1}, otherwise: bb2];
_{n+1} = copy _2; _{n} = Sub(move _{n+1}, const 1_usize); _{n+2} = PtrMetadata(copy _1); _{n+3} = Lt(copy _{n}, copy _{n+2}); assert(move _{n+3}, "index out of bounds: the length is {{}} but the index is {{}}", move _{n+2}, copy _{n}) -> [success: bb3, unwind unreachable];
{test}
_2 = Sub(copy _2, const 1_usize); goto -> bb1;
goto -> bb{end};
goto -> bb{end};
_{n+4} = RangeTo::<usize> {{ end: move _2 }}; _0 = {index}(move _1, move _{n+4}) =>
return;"""


def label(front):
    start = "_2 = c_str_prefix(move _1) =>" if front else "goto -> bb1;"
    take = "_5 = &(*_2)[0 of 1]; _6 = &(*_2)[1:];" if front else "_4 = &(*_1)[:-1]; _5 = &(*_1)[-1 of 1];"
    end = "rtrim_ascii_ws" if front else "alloc::slice::<impl [u8]>::to_vec"
    n = 2 if front else 1
    return f"""{start}
_{n+1} = PtrMetadata(copy _{n}); _{n+2} = Ge(copy _{n+1}, const 1_usize); switchInt(move _{n+2}) -> [0: bb6, otherwise: bb2];
{take} _{n+5} = {space}(move _5) =>
switchInt(move _{n+5}) -> [0: bb5, otherwise: bb4];
_{n} = copy _{n+4 if front else 4}; goto -> bb1;
goto -> bb6;
_0 = {end}(move _{n}) =>
return;"""


rm = f"""goto -> bb1;
_3 = copy _1; _4 = const b"//" as &[u8] (PointerCoercion(Unsize, Implicit)); _2 = core::slice::<impl [u8]>::ends_with(move _3, move _4) =>
switchInt(move _2) -> [0: bb5, otherwise: bb3];
_5 = copy _1; _8 = PtrMetadata(copy _1); _7 = Sub(move _8, const 1_usize); _6 = RangeTo::<usize> {{ end: move _7 }}; _1 = {index}(move _5, move _6) =>
goto -> bb1;
_0 = copy _1; return;"""

rmdir = f"""goto -> bb1;
_4 = &(*_1); _3 = {vec}::len(move _4) =>
_2 = Gt(move _3, const 1_usize); switchInt(move _2) -> [0: bb10, otherwise: bb3];
_9 = &(*_1); _8 = <alloc::vec::Vec<u8> as Deref>::deref(move _9) =>
_7 = core::slice::<impl [u8]>::last(move _8) =>
_6 = &_7; _5 = <core::option::Option<&u8> as PartialEq>::eq(move _6, const ports::rmdir::strip_trailing_slashes::promoted[0]) =>
switchInt(move _5) -> [0: bb9, otherwise: bb7];
_10 = {vec}::pop(copy _1) =>
goto -> bb1;
goto -> bb11;
goto -> bb11;
return;"""

ows = """goto -> bb1;
_2 = PtrMetadata(copy _1); _3 = Ge(copy _2, const 1_usize); switchInt(move _3) -> [0: bb4, otherwise: bb2];
switchInt(copy (*_1)[0 of 1]) -> [32: bb3, 9: bb3, otherwise: bb4];
_4 = &(*_1)[1:]; _1 = copy _4; goto -> bb1;
_5 = PtrMetadata(copy _1); _6 = Ge(copy _5, const 1_usize); switchInt(move _6) -> [0: bb7, otherwise: bb5];
switchInt(copy (*_1)[-1 of 1]) -> [32: bb6, 9: bb6, otherwise: bb7];
_7 = &(*_1)[:-1]; _1 = copy _7; goto -> bb4;
_0 = copy _1; return;"""

rules = {
    "primitives": {"normalize_rm_arg": (rm, "keepSlash"), "strip_trailing_slashes": (rmdir, "trimRoot"),
                   "strip_trailing_slashes_slice": (tail(True), "trimRoot"), "trim_ws": (tail(False), "trimAscii")},
    "primitive_core": {"rtrim_ascii_ws": (label(False), "trimAscii"), "trim_cstr_both": (label(True), "trimLabel")},
    "fetch": {"trim_ows": (ows, "trimOws")},
}


def validate(arch, files, out):
    hits = {}
    for crate, methods in rules.items():
        f, = [p for p in files if p.name.startswith("rustbox_"+crate+"-")
              and ("fn "+next(iter(methods))+"(") in p.read_text()]
        text = f.read_text()
        if crate == "primitives":
            refs = re.findall(r"^const strip_trailing_slashes::promoted\[0\]: &core::option::Option<&u8> = \{\n(.*?)^\}", text, re.M | re.S)
            if [graph(x) for x in refs] != ["_4 = const 47_u8; _3 = &_4; _2 = &(*_3); "
                    "_1 = core::option::Option::<&u8>::Some(move _2); _0 = &_1; return;"]:
                raise ValueError("rmdir slash")
        seen = set()
        for pos, sig, body in bodies(text):
            name = sig[3:].partition("(")[0]
            if name not in methods:
                continue
            pattern, proof = methods[name]
            header = "(_1: &[u8]) -> "+("Vec<u8>" if crate == "primitive_core" else "&[u8]")
            if pattern == rmdir:
                header = "(_1: &mut alloc::vec::Vec<u8>) -> ()"
            if name in seen or sig != "fn "+name+header+" {" or capture(pattern, graph(body)) is None:
                raise ValueError((name, graph(body)))
            hits[f.name, text.count("\n", 0, pos)+1, sig] = "trim", proof
            seen.add(name)
        if seen != methods.keys():
            raise ValueError((crate, seen))
    proof = out/(arch+"-trim.lean")
    names = ["cursor", "trimSpec", "trimZero", "trimSides"] + sorted({proof for _, proof in hits.values()})
    proof.write_text((here/"trim.lean.in").read_text()+"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(proof, names)
    print(arch, len(hits), "path and whitespace loops")
    return hits
