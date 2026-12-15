"""Bind the two streaming callbacks to the counter and publication proofs.

Accept only these whole block sequences. Expand the abbreviations to rustc
syntax before comparison, including capture types and all return edges.
"""
import re
from values import bodies, check_lean, here, instructions, root

string = "alloc::string::String"
vec = "alloc::vec::Vec<u8>"
cell = "core::cell::Cell<u64>"
result = "core::result::Result"


def callback(body, read):
    graph = instructions(body)
    arg, ret = ("&mut [u8]", "usize") if read else ("&[u8]", "()")
    borrow = "&'a mut [u8]" if read else "&'a [u8]"
    fn = f"dyn for<'a> FnMut({borrow}) -> {result}<{ret}, {string}>"
    callee = f"<{fn} as FnMut<({arg},)>>::call_mut"
    handle = "&mut " + fn.replace(" FnMut(", " core::ops::FnMut(")
    slots = [("read", handle), ("packed", "&"+cell)] if read else [
        ("total", "&mut u64"), ("item", "&u64"), ("guarded", "&bool"), ("ratio", "&u64"),
        ("packed", "&"+cell), ("hold", "&bool"), ("prefix", "&mut "+vec), ("write", handle)]

    def place(i):
        return f"((*_1).{i}: {slots[i][1]})"

    for i, (name, _) in enumerate(slots):
        if body.count(f"    debug {name} => (*{place(i)});\n") != 1:
            raise ValueError(("unexpected capture", name))

    def get(local, slot, value=None):
        op = f"_{local} = no_retag copy {place(slot)};"
        return [op] if value is None else [op, f"_{value} = copy (*_{local});"]

    def call(n, op, dest):
        return f"_{n} = {op} -> [return: bb{dest}, unwind unreachable];"

    def jump(dest):
        return f"goto -> bb{dest};"

    def branch(n, zero, other):
        return f"switchInt(move _{n}) -> [0: bb{zero}, otherwise: bb{other}];"

    def attempt(n, value, d, good, bad, impossible, err, next_block):
        return [[call(n, f"<{result}<{value}, {err}> as Try>::branch(move _{n+1})", next_block)],
                [f"_{d} = discriminant(_{n});",
                 f"switchInt(move _{d}) -> [0: bb{good}, 1: bb{bad}, otherwise: bb{impossible}];"]]

    def fail(n, dst, err, dest):
        how = "copy" if err == "&str" else "move"
        return [f"_{dst} = {how} ((_{n} as Break).0: {result}<core::convert::Infallible, {err}>);",
                call(0, f"<{result}<{ret}, {string}> as FromResidual<{result}<Infallible, {err}>>>::from_residual(move _{dst})", dest)]

    num = "core::num::<impl u64>::"
    if read:
        expected = [
            [*get(13, 0), "_5 = (copy _2,);", call(4, callee+"(move _13, move _5)", 1)],
            *attempt(3, ret, 6, 4, 5, 3, string, 2), ["unreachable;"],
            ["_8 = copy ((_3 as Continue).0: usize);", *get(14, 1), *get(15, 1),
             call(11, "Cell::<u64>::get(move _15)", 7)],
            fail(3, 7, string, 6), [jump(10)],
            ["_12 = copy _8 as u64 (IntToInt);", call(10, num+"saturating_add(move _11, move _12)", 8)],
            [call(9, "Cell::<u64>::set(move _14, move _10)", 9)],
            [f"_0 = {result}::<usize, {string}>::Ok(copy _8);", jump(10)], ["return;"]]
    else:
        def limit(i):
            (n,) = re.findall(r"const (\d+)_u64", " ".join(graph[i]))
            return n

        slack, cap, window = map(limit, (11, 12, 22))
        error = f"_0 = {result}::<(), {string}>::Err"
        into = f"<&str as Into<{string}>>::into"
        expected = [
            [*get(41, 0, 6), "_8 = PtrMetadata(copy _2);", "_7 = move _8 as u64 (IntToInt);",
             call(5, num+"checked_add(move _6, move _7)", 1)],
            [call(4, "core::option::Option::<u64>::ok_or::<&str>(move _5, const ITEM_LIMIT)", 2)],
            *attempt(3, "u64", 9, 5, 6, 4, "&str", 3), ["unreachable;"],
            ["_11 = copy ((_3 as Continue).0: u64);", *get(42, 0), "(*_42) = copy _11;",
             *get(43, 0, 13), *get(44, 1, 14), "_12 = Gt(move _13, move _14);", branch(12, 9, 8)],
            fail(3, 10, "&str", 7), [jump(41)], [call(15, into+"(const ITEM_LIMIT)", 10)],
            [*get(45, 2, 17), branch(17, 15, 11)], [error+"(move _15);", jump(41)],
            [*get(46, 0, 19), f"_18 = Gt(move _19, const {slack}_u64);", branch(18, 14, 12)],
            [*get(47, 3, 20), call(16, f"<u64 as Ord>::min(move _20, const {cap}_u64)", 13)],
            [jump(16)], [jump(15)], [*get(48, 3, 16), jump(16)],
            [*get(49, 0, 22), *get(50, 4), call(24, "Cell::<u64>::get(move _50)", 17)],
            [call(23, num+"saturating_mul(move _24, move _16)", 18)],
            ["_21 = Gt(move _22, move _23);", branch(21, 21, 19)],
            [call(25, into+'(const "expansion ratio limit exceeded")', 20)],
            [error+"(move _25);", jump(40)], [*get(51, 5, 26), branch(26, 26, 22)],
            [*get(52, 0, 28), f"_27 = Le(move _28, const {window}_u64);", branch(27, 25, 23)],
            [*get(53, 6), call(29, "alloc::vec::Vec::<u8>::extend_from_slice(move _53, move _2)", 24)],
            [f"_0 = {result}::<(), {string}>::Ok(const ());", jump(40)], [jump(26)],
            [*get(54, 6), "_31 = &(*_54);", call(30, "alloc::vec::Vec::<u8>::is_empty(move _31)", 27)],
            [branch(30, 29, 28)], [jump(38)],
            [*get(55, 7), *get(56, 6), "_36 = &(*_56);", call(35, f"<{vec} as Deref>::deref(move _36)", 30)],
            ["_34 = (copy _35,);", call(33, callee+"(move _55, move _34)", 31)],
            *attempt(32, ret, 37, 33, 34, 4, string, 32),
            [call(39, "alloc::vec::Vec::<u8>::new()", 36)], fail(32, 38, string, 35), [jump(40)],
            [*get(57, 6), "drop((*_57)) -> [return: bb37, unwind unreachable];"],
            [*get(58, 6), "(*_58) = move _39;", jump(38)],
            [*get(59, 7), "_40 = (copy _2,);", call(0, callee+"(move _59, move _40)", 39)],
            [jump(41)], [jump(41)], ["return;"]]
    if len(graph) != len(expected):
        raise ValueError("changed callback block count")
    for i, (actual, want) in enumerate(zip(graph, expected)):
        if actual != want:
            raise ValueError((i, actual, want))
    if not read:
        return slack, cap, window


def validate(arch, files, out):
    source = (root/"proofs/ArchiveSpec.lean").read_text() + (here/"Budget.lean.in").read_text()
    hits = {}
    for f in files:
        if not f.name.startswith("rustbox_archive-"):
            continue
        text = f.read_text()
        for pos, sig, body in bodies(text):
            name = sig.partition("(")[0]
            read = name == "fn decode_limited::{closure#0}"
            if not read and name != "fn decode_limited::{closure#1}::{closure#0}":
                continue
            constants = callback(body, read)
            if not read:
                if text.count('const ITEM_LIMIT: &str = const "item size limit exceeded";') != 1:
                    raise ValueError("item diagnostic changed")
                bad = callback(body.replace("const 100_u64", "const 101_u64"), False)
                for token, n in zip(("SLACK", "CAP", "WINDOW", "BAD"), (*constants, bad[1])):
                    source = source.replace(token, n)
            hits[f.name, text.count("\n", 0, pos)+1, sig] = "budget", "counted_read" if read else "chunk_limit"
    if len(hits) != 2 or len(set(hits.values())) != 2:
        raise ValueError("missing archive callbacks")
    names = ["counted_read", "ordered_flush", "chunk_limit", "cap_witness"]
    dest = out / (arch + "-budget.lean")
    dest.write_text(source + "".join(f"#print axioms Checked.{n}\n" for n in names))
    check_lean(dest, names)
    print(arch, "two archive callbacks, write ordering and a changed cap witness")
    return hits
