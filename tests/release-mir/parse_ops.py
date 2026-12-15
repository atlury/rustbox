"""Bind release checked decimal loops and fold callbacks to positional notation.

Trust validated MIR, the slice/iterator and try_fold laws, ASCII predicates,
checked integer operations and Option/Result branches. u8 subtraction only
runs on validated digits. usize is 64 bits on both targets. Allocation succeeds.
"""
import re

from fs_ops import call
from values import bodies, check_lean, here, instructions

O, N = "core::option::Option", "core::num::<impl"
I, B = "<core::slice::Iter<'_, u8> as Iterator>", "core::slice::<impl [u8]>"
D = N + " u8>::is_ascii_digit"
R, S = "core::result::Result", "alloc::string::String"
ret = ["return;"]
types = {"trim_lead_ws": None, "parse_wrap_cols": "usize",
         "parse_dec_usize": "usize", "parse_col_u32": "u32", "split::parse_u64_strict": "u64",
         "chroot::parse_u32_strict": "u32", "parse_header_u64": "u64",
         "chown_common::parse_u32_strict": "u32", "cut::number": "usize"}


def check(g, expected):
    if len(g) != len(expected):
        raise ValueError(("wrong decimal block count", len(g), len(expected)))
    for i, (a, b) in enumerate(zip(g, expected)):
        if a != b:
            raise ValueError(("unexpected decimal parser", i, a, b))


def goto(i):
    return f"goto -> bb{i};"


def branch(value, zero, one, other=None):
    one = f"1: bb{one}, otherwise: bb{other}" if other is not None else f"otherwise: bb{one}"
    return f"switchInt(move _{value}) -> [0: bb{zero}, {one}];"


def discr(local, src, zero, one, other):
    return [f"_{local} = discriminant(_{src});", branch(local, zero, one, other)]


def fail(t, target):
    return [call(f"_0 = <{O}<{t}> as FromResidual<{O}<Infallible>>>::from_residual("
                 f"const {O}::<Infallible>::None)", target)]


def attempt(t, value, target):
    return [call(f"_{value-1} = <{O}<{t}> as Try>::branch(move _{value})", target)]


def mul(t, radix, dst, src, target):
    return call(f"_{dst} = {N} {t}>::checked_mul(move _{src}, const {radix}_{t})", target)


def add(t, dst, src, target):
    return call(f"_{dst} = {N} {t}>::checked_add(move _{src}, move _{src+1})", target)


def subtract(t, dst, byte, target):
    return [f"_{dst+1} = Sub(copy _{byte}, const 48_u8);",
            call(f"_{dst} = <{t} as From<u8>>::from(move _{dst+1})", target)]


def iterate(i, bb):
    """A for loop starts with iterator _i, then Some(&byte) or None."""
    return [[f"_{i+1} = move _{i};", goto(bb+1)],
            [f"_{i+3} = &mut _{i+1};", call(f"_{i+2} = {I}::next(move _{i+3})", bb+2)],
            discr(i+4, i+2, bb+5, bb+4, bb+3), ["unreachable;"]]


def read(i, ref):
    return [f"_{ref} = no_retag copy ((_{i+2} as Some).0: &u8);", f"_{i+5} = copy (*_{ref});"]


def accumulate(t, bb, i, acc, byte, loop, invalid, out):
    """Two checked operations, each with its own short circuit to None."""
    wide = int(t != "usize")
    k = bb + 2
    lower = [f"_{i+2} = copy ((_{i-1} as Continue).0: {t});"]
    plus = add(t, i-2, i+2, k+3+wide)
    if wide:
        lower += subtract(t, i+3, byte, k+3)
    else:
        lower += [f"_{i+4} = Sub(copy _{byte}, const 48_u8);", f"_{i+3} = move _{i+4} as usize (IntToInt);", plus]
    return [attempt(t, i, bb+1), discr(i+1, i-1, k, k+1, invalid), lower, fail(t, k+2), [goto(out)],
            *([[plus]] if wide else []), attempt(t, i-2, k+4+wide),
            discr(i+5, i-3, k+5+wide, k+6+wide, invalid),
            [f"_{acc} = copy ((_{i-3} as Continue).0: {t});", goto(loop)], fail(t, out)]


def inline(t, radix):
    end = 24 if t == "usize" else 25
    none = f"_0 = const {O}::<{t}>::None;"
    return [[call(f"_2 = {B}::is_empty(copy _1)", 1)], [branch(2, 3, 2)], [none, goto(end)],
            [f"_20 = const 0_{t};", call("_3 = <&[u8] as IntoIterator>::into_iter(move _1)", 4)],
            *iterate(3, 4), read(3, 21) + ["_10 = &_8;", call(f"_9 = {D}(move _10)", 10)],
            [f"_0 = {O}::<{t}>::Some(move _20);", goto(end)], [branch(9, 12, 11)],
            [mul(t, radix, 14, 20, 13)], [none, goto(end-1)],
            *accumulate(t, 13, 14, 20, 8, 5, 7, end-2), [goto(end-1)], [goto(end)], ret]


def guard(arg, bb, cb=None):
    """Reject empty slices and slices containing any non-digit."""
    i = arg + (1 if arg == 1 else 2)
    ty, fn = (cb, "const ZeroSized: " + cb) if cb else (f"for<'a> fn(&'a u8) -> bool {{{D}}}", D)
    return [[call(f"_{i} = {B}::is_empty(copy _{arg})", bb+1)], [branch(i, bb+2, bb+7)],
            [call(f"_{i+3} = {B}::iter(copy _{arg})", bb+3)],
            [f"_{i+2} = &mut _{i+3};", call(f"_{i+1} = {I}::all::<{ty}>(move _{i+2}, {fn})", bb+4)],
            [branch(i+1, bb+6, bb+5)]]


def strip_plus(arg, dst, bb):
    return [[call(f'_{dst+1} = {B}::strip_prefix::<[u8; 1]>(copy _{arg}, const b"+")', bb+1)],
            [call(f"_{dst} = {O}::<&[u8]>::unwrap_or(move _{dst+1}, move _{arg})", bb+2)]]


def filtered(t, radix, cb):
    # numfmt trims and strips one '+'. chroot reserves UINT32_MAX.
    header = t == "u64"
    a, bb, i = (3, 3, 9) if header else (1, 0, 6)
    acc = i+15
    pred = "Gt(move _26, const 0_u64)" if header else "Ne(move _23, const u32::MAX)"
    start = [[call("_2 = trim_lead_ws(move _1)", 1)], *strip_plus(2, 3, 1)] if header else []
    end = bb+26
    return [*start, *guard(a, bb, cb),
            [f"_{acc} = const 0_{t};", call(f"_{i} = <&[u8] as IntoIterator>::into_iter(move _{a})", bb+8)],
            [goto(bb+7)], [f"_0 = const {O}::<{t}>::None;", goto(end)], *iterate(i, bb+8),
            read(i, acc+3)+[mul(t, radix, i+9, acc, bb+14)],
            [f"_{acc+2} = copy _{acc};", f"_{acc+1} = {pred};",
             call(f"_0 = core::bool::<impl bool>::then_some::<{t}>(move _{acc+1}, move _{acc})", bb+24)],
            *accumulate(t, bb+14, i+9, acc, i+5, bb+9, bb+11, bb+25),
            [goto(end+int(header))], [goto(end)], *([[goto(end+1)]] if header else []), ret]


def fold_step(t, radix):
    cut = t == "usize"
    i = 5 if cut else 6
    begin = [] if cut else ["_4 = copy (*_3);"]
    lower = [f"_{i+2} = copy ((_{i-1} as Continue).0: {t});"]
    lower += ([call("_9 = <&u8 as Sub<u8>>::sub(move _3, const 48_u8)", 7)] if cut else subtract(t, 9, 4, 7))
    widen = ["_8 = move _9 as usize (IntToInt);"] if cut else []
    return [begin+[mul(t, radix, i, 2, 1)], attempt(t, i, 2), discr(i+1, i-1, 4, 5, 3), ["unreachable;"],
            lower, fail(t, 6), [goto(9)], widen+[add(t, 0, i+2, 8)], [goto(9)], ret]


def fold(t, cb):
    cut = t == "usize"
    i = 11 if cut else 7
    out = 9 if cut else 0
    it = [call(f"_{i} = {B}::iter(move _1)", 9 if cut else 8)]
    step = [f"_{i-1} = &mut _{i};", call(f"_{out} = {I}::try_fold::<{t}, {cb}, {O}<{t}>>("
            f"move _{i-1}, const 0_{t}, const ZeroSized: {cb})", 10 if cut else 9)]
    if not cut:
        return [*guard(1, 0), it, [goto(7)], [f"_0 = const {O}::<u32>::None;", goto(10)], step, [goto(10)], ret]
    return [*guard(1, 0), it, [goto(7)],
            [call(f'_6 = <&str as Into<{S}>>::into(const "cut: invalid range")', 8)],
            [f"_0 = {R}::<usize, {S}>::Err(move _6);", goto(21)], step,
            [call(f'_8 = {O}::<usize>::ok_or::<&str>(move _9, const "cut: range overflow")', 11)],
            [call(f"_7 = <{R}<usize, &str> as Try>::branch(move _8)", 12)],
            discr(12, 7, 14, 15, 13), ["unreachable;"],
            ["_14 = copy ((_7 as Continue).0: usize);", "switchInt(copy _14) -> [0: bb17, otherwise: bb18];"],
            [f"_13 = copy ((_7 as Break).0: {R}<core::convert::Infallible, &str>);",
             call(f"_0 = <{R}<usize, {S}> as FromResidual<{R}<Infallible, &str>>>::from_residual(move _13)", 16)],
            [goto(21)], [call(f'_15 = <&str as Into<{S}>>::into(const "cut: positions start at 1")', 19)],
            [f"_0 = {R}::<usize, {S}>::Ok(copy _14);", goto(20)], [f"_0 = {R}::<usize, {S}>::Err(move _15);", goto(20)],
            [goto(21)], ret]


def trimming():
    return [[goto(1)], ["_3 = copy _1;", call(f"_2 = {B}::split_first(move _3)", 2)],
            ["_4 = discriminant(_2);", "switchInt(move _4) -> [1: bb3, 0: bb7, otherwise: bb8];"],
            ["_9 = no_retag copy (((_2 as Some).0: (&u8, &[u8])).0: &u8);", "_5 = copy (*_9);",
             "_6 = copy (((_2 as Some).0: (&u8, &[u8])).1: &[u8]);", "_8 = &_5;",
             call(f"_7 = {N} u8>::is_ascii_whitespace(move _8)", 4)],
            [branch(7, 6, 5)], ["_1 = copy _6;", goto(1)], [goto(7)], ["_0 = copy _1;", "return;"], ["unreachable;"]]


def wrapping(radix, cb):
    none = f"_0 = const {O}::<usize>::None;"
    return [[call("_2 = core::slice::ascii::<impl [u8]>::trim_ascii_start(move _1)", 1)],
            [call(f"_3 = {B}::is_empty(copy _2)", 2)], [branch(3, 3, 6)],
            ["_5 = PtrMetadata(copy _2);", "_6 = Lt(const 0_usize, copy _5);",
             'assert(move _6, "index out of bounds: the length is {} but the index is {}", move _5, const 0_usize)'
             ' -> [success: bb4, unwind unreachable];'],
            ["_4 = copy (*_2)[0 of 1];", "switchInt(copy _4) -> [45: bb5, otherwise: bb7];"],
            [goto(6)], [none, goto(30)], *strip_plus(2, 7, 7), *guard(7, 9),
            ["_24 = const 0_i64;", call("_13 = <&[u8] as IntoIterator>::into_iter(move _7)", 17)],
            [goto(16)], [none, goto(29)], *iterate(13, 17),
            read(13, 27)+[mul("i64", radix, 20, 24, 23)],
            [call("_26 = <usize as TryFrom<i64>>::try_from(move _24)", 27)],
            ["_22 = &_18;", f"_21 = {cb} {{ b: copy _22 }};",
             call(f"_19 = {O}::<i64>::and_then::<i64, {cb}>(move _20, move _21)", 24)],
            discr(23, 19, 25, 26, 20), [f"_0 = const {O}::<usize>::Some(0_usize);", goto(29)],
            ["_24 = copy ((_19 as Some).0: i64);", goto(18)],
            [call(f"_25 = {R}::<usize, core::num::TryFromIntError>::unwrap_or(move _26, const 0_usize)", 28)],
            [f"_0 = {O}::<usize>::Some(move _25);", goto(31)], [goto(30)], [goto(31)], ret]


def callback(group, name, end):
    tag = name + "::{closure#0}"
    sig, g, key = group[tag]
    span, = re.findall(r"\{closure@applets/primitives/src/[^}]+\}", sig)
    check([sig], [f"fn {tag}(_1: " + end.replace("@", span) + " {"])
    return span, g, key


def radix_of(graph):
    radix, = re.findall(r"::checked_mul\(move _\d+, const (\d+)_", str(graph))
    return radix


def translate(name, group):
    sig, g, _ = group[name]
    t = types[name]
    out = {"cut::number": f"{R}<usize, {S}>", "trim_lead_ws": "&[u8]"}.get(name, f"{O}<{t}>")
    check([sig], [f"fn {name}(_1: &[u8]) -> {out} {{"])
    if name == "trim_lead_ws":
        check(g, trimming())
        return "trim bs = bs.dropWhile space := trim_ok bs", None
    cap = "(2^32-1)" if t == "u32" else "(2^64-1)"
    if name in ("cut::number", "chown_common::parse_u32_strict"):
        cb, inner, key = callback(group, name, f"&mut @, _2: {t}, _3: &u8) -> {O}<{t}>")
        radix = radix_of(inner)
        check(inner, fold_step(t, radix))
        check(g, fold(t, cb))
        lemma = (f"(a : Nat) (b : UInt8) (h : 48 ≤ b.toNat) : step {cap} {radix} a b = "
                 f"if 10*a + b.toNat - 48 ≤ {cap} then some (10*a + b.toNat - 48) else none "
                 f":= step_ok {cap} a b h")
        if name == "cut::number":
            return f"cut {cap} {radix} bs = cutSpec bs := cut_ok bs", (key, lemma)
        return f"strict true {cap} {radix} bs = expected (2^32-1) bs := strict_ok true _ bs", (key, lemma)
    radix = radix_of(g)
    if name == "parse_wrap_cols":
        cb, inner, key = callback(group, name, f"@, _2: i64) -> {O}<i64>")
        check(inner, [["_6 = no_retag copy (_1.0: &u8);", "_5 = copy (*_6);", "_4 = Sub(move _5, const 48_u8);",
                       call("_3 = <i64 as From<u8>>::from(move _4)", 1)], [add("i64", 0, 2, 2)], ret])
        check(g, wrapping(radix, cb))
        lemma = ("(a : Int) (b : UInt8) (h : -(2^63) ≤ a) (hd : 48 ≤ b.toNat) : addDigit a b = "
                 "if a + b.toNat - 48 ≤ 9223372036854775807 then some (a + b.toNat - 48) else none := by\n"
                 "  dsimp [addDigit]; rw [digit_sub b hd]; split <;> split <;> simp_all <;> omega")
        return (f"wrap {radix} (bs.dropWhile space) = wrapSpec (bs.dropWhile space) := wrap_ok _", (key, lemma))
    if name in ("chroot::parse_u32_strict", "parse_header_u64"):
        cb, inner, _ = callback(group, name, "&mut @, _2: &u8) -> bool")
        check(inner, [[call(f"_0 = {D}(move _2)", 1)], ret])
        check(g, filtered(t, radix, cb))
        if name == "parse_header_u64":
            return (f"(strict true {cap} {radix} (plus (trim bs))).filter (fun n => decide (n > 0)) = "
                    "positive (plus (bs.dropWhile space)) := by rw [trim_ok]; exact positive_ok _", None)
        return (f"(strict true {cap} {radix} bs).filter (· != 4294967295) = expected 4294967294 bs "
                ":= exclude_max bs", None)
    check(g, inline(t, radix))
    limit = 4294967295 if name == "parse_col_u32" else 18446744073709551615
    return f"strict false {cap} {radix} bs = expected {limit} bs := strict_ok false _ bs", None


def validate(arch, files, out):
    source = (here / "parse_ops.lean.in").read_text()
    hits, proofs = {}, []
    for path in files:
        if path.name.split("-")[0] != "rustbox_primitives":
            continue
        text = path.read_text()
        group = {}
        for pos, sig, body in bodies(text):
            name = sig[3:].split("(")[0]
            if name.split("::{closure")[0] not in types:
                continue
            if name in group:
                raise ValueError(("duplicate decimal parser", name))
            group[name] = sig, instructions(body), (path.name, text.count("\n", 0, pos)+1, sig)
        if not group:
            continue
        for name in types:
            proof = "decimal_" + name.replace("::", "_")
            try:
                term, extra = translate(name, group)
            except (ValueError, KeyError, IndexError) as exc:
                raise ValueError(("decimal parser mismatch", name)) from exc
            hits[group[name][2]] = "parse_ops", proof
            source += f"theorem {proof} (bs : Bytes) : {term}\n"
            proofs.append(proof)
            if extra:
                key, lemma = extra
                hits[key] = "parse_ops", proof + "_step"
                source += f"theorem {proof}_step {lemma}\n"
                proofs.append(proof + "_step")
            if name in ("parse_col_u32", "chown_common::parse_u32_strict"):
                # Wrong radix changes the value of "10". Re-run graph recognition,
                # including the try_fold closure when present, on each mutant.
                key = name + ("::{closure#0}" if extra else "")
                sig, graph, loc = group[key]
                wrong = [[s.replace("10_u32", "8_u32") for s in bb] for bb in graph]
                changed, _ = translate(name, {**group, key: (sig, wrong, loc)})
                lhs = changed.split(" bs = ")[0]
                source += (f"theorem {proof}_changed : {lhs} [49,48] ≠ expected 4294967295 [49,48] "
                           ":= by decide\n")
                proofs.append(proof + "_changed")
    if len(hits) != len(types)+3 or len(set(proofs)) != len(hits)+2:
        raise ValueError(("incomplete decimal proofs", proofs))
    dest = out / (arch + "-parse-ops.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "decimal loop and callback contracts, two mutation witnesses")
    return hits
