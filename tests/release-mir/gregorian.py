"""Exact release graphs for Gregorian month lengths and signed civil date conversions."""
from values import bodies, check_lean, declarations, here, instructions


def month(ty, end, feb):
    return ("switchInt(copy _2) -> [1: bb4, 3: bb4, 5: bb4, 7: bb4, 8: bb4, 10: bb4, 12: bb4, "
            "4: bb3, 6: bb3, 9: bb3, 11: bb3, 2: bb2, otherwise: bb1];",
            f"_0 = const 0_{ty}; goto -> bb{end};", feb,
            f"_0 = const 30_{ty}; goto -> bb{end};", f"_0 = const 31_{ty}; goto -> bb{end};")


def checked(d, r, bb, op, no, yes):
    # Positive divisors rule out both zero and MIN % -1.
    a, b, c, e, f, g, h = (f"_{i}" for i in range(r, r+7))
    k = f"const {d}_i32"
    return (f'{c} = copy _1; {e} = Eq({k}, const 0_i32); assert(!move {e}, "attempt to calculate the '
            f'remainder of `{{}}` with a divisor of zero", copy {c}) -> [success: bb{bb}, unwind unreachable];',
            f'{f} = Eq({k}, const -1_i32); {g} = Eq(copy {c}, const i32::MIN); {h} = BitAnd(move {f}, move {g}); '
            f'assert(!move {h}, "attempt to compute the remainder of `{{}} % {{}}`, which would overflow", '
            f'copy {c}, {k}) -> [success: bb{bb+1}, unwind unreachable];',
            f"{b} = Rem(move {c}, {k}); {a} = {op}(move {b}, const 0_i32); "
            f"switchInt(move {a}) -> [0: bb{no}, otherwise: bb{yes}];")


core = "rustbox_primitive_core"
cron = "rustbox_init_core"
first, *rest = checked(4, 3, 5, "Eq", 12, 7)
graphs = {
    ("rustbox_primitives", "fn day_of_year(_1: i64, _2: u8, _3: u8) -> u16 {", False): ("ordinal", (
        "_0 = <u16 as From<u8>>::from(move _3) -> [return: bb1, unwind unreachable];",
        "_5 = core::ops::Range::<u8> { start: const 1_u8, end: copy _2 }; _4 = <core::ops::Range<u8> as IntoIterator>::into_iter(move _5) -> [return: bb2, unwind unreachable];",
        "_6 = move _4; goto -> bb3;",
        "_8 = &mut _6; _7 = <core::ops::Range<u8> as Iterator>::next(move _8) -> [return: bb4, unwind unreachable];",
        "_9 = discriminant(_7); switchInt(move _9) -> [0: bb7, 1: bb6, otherwise: bb5];",
        "unreachable;",
        "_10 = copy ((_7 as Some).0: u8); _13 = <i64 as From<u8>>::from(move _10) -> [return: bb8, unwind unreachable];",
        "return;",
        "_12 = days_in_month(copy _1, move _13) -> [return: bb9, unwind unreachable];",
        "_11 = move _12 as u16 (IntToInt); _0 = Add(copy _0, move _11); goto -> bb3;",
    )),
    (core, "fn is_leap_year(_1: i64) -> bool {", False): ("leap", (
        "_2 = Rem(copy _1, const 4_i64); switchInt(copy _2) -> [0: bb1, otherwise: bb2];",
        "_3 = Rem(copy _1, const 100_i64); switchInt(copy _3) -> [0: bb4, otherwise: bb3];",
        "_0 = const false; goto -> bb6;", "_0 = const true; goto -> bb5;",
        "_4 = Rem(copy _1, const 400_i64); _0 = Eq(move _4, const 0_i64); goto -> bb5;",
        "goto -> bb6;", "return;")),
    (core, "fn days_in_month(_1: i64, _2: i64) -> i64 {", False): ("month", (
        *month("i64", 9, "_3 = is_leap_year(move _1) -> [return: bb5, unwind unreachable];"),
        "switchInt(move _3) -> [0: bb7, otherwise: bb6];",
        "_0 = const 29_i64; goto -> bb8;", "_0 = const 28_i64; goto -> bb8;", "goto -> bb9;", "return;")),
    (cron, "fn days_in_month(_1: i32, _2: u8) -> u8 {", False): ("month", (
        *month("u8", 14, "_3 = Rem(copy _1, const 4_i32); switchInt(copy _3) -> [0: bb5, otherwise: bb8];"),
        "_4 = Rem(copy _1, const 100_i32); switchInt(copy _4) -> [0: bb7, otherwise: bb6];",
        "goto -> bb11;", "goto -> bb9;", "goto -> bb9;",
        "_5 = Rem(copy _1, const 400_i32); switchInt(copy _5) -> [0: bb10, otherwise: bb12];",
        "goto -> bb11;", "_0 = const 29_u8; goto -> bb13;", "_0 = const 28_u8; goto -> bb13;",
        "goto -> bb14;", "return;")),
    (cron, "fn days_in_month(_1: i32, _2: u8) -> u8 {", True): ("month", (
        *month("u8", 20, first), *rest, *checked(100, 10, 8, "Ne", 11, 10),
        "goto -> bb17;", "goto -> bb13;", "goto -> bb13;", *checked(400, 17, 14, "Eq", 18, 16),
        "goto -> bb17;", "_0 = const 29_u8; goto -> bb19;", "_0 = const 28_u8; goto -> bb19;",
        "goto -> bb20;", "return;")),
}

forward, reverse = (tuple(s.splitlines()) for s in (here/"Civil.mir.in").read_text().strip().split("\n\n"))
for crate in (cron, core):
    graphs[crate, "fn days_from_civil(_1: i64, _2: i64, _3: i64) -> i64 {", False] = "calendar", forward
    graphs[crate, "fn civil_from_days(_1: i64) -> (i64, i64, i64) {", False] = "reconstruct", reverse


def validate(arch, files, out):
    expected_graphs = graphs.copy()
    for item in (here/"Calendar.mir.in").read_text().strip().split("\n\n"):
        head, *steps = item.splitlines()
        label, sig = head.split(" ", 1)
        crate = "rustbox_primitives" if label == "localePair" else core
        expected_graphs[crate, sig, False] = label, tuple(steps)
    if len(expected_graphs) != len(graphs)+5:
        raise ValueError("time graphs")
    tables = declarations(out/(arch+".types"))
    decl, = [t for key, t in tables.items() if key.startswith(core+"-")]
    units = "Year Month Week Day Hour Minute Second".split()
    if (decl["tz_datetime::RelUnit"] != [[name, str(i), "unit"] for i, name in enumerate(units)]
            or decl["tz_datetime::RelAdjust"] != [["named years months days hours minutes seconds ns"]]):
        raise ValueError("relative adjustment layout")
    seen, claims = set(), {}
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in (core, cron, "rustbox_primitives"):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            key = crate, sig, text.endswith("// MIR FOR CTFE\n", 0, pos)
            if key in expected_graphs:
                name, expected = expected_graphs[key]
                if key in seen or tuple(" ".join(row) for row in instructions(body)) != expected:
                    raise ValueError(key)
                seen.add(key)
                claims[path.name, text.count("\n", 0, pos)+1, sig] = "gregorian", name
    if seen != expected_graphs.keys():
        raise ValueError(expected_graphs.keys()-seen)
    dest = out / (arch+"-calendar.lean")
    dest.write_text((here/"calendar.lean.in").read_text())
    check_lean(dest, ["leap", "month", "ordinal", "elapsedBound", "yearWindow", "relative",
                      "zoneSplit", "localePair", "sleepScale"])
    dest = out / (arch+"-civil.lean")
    dest.write_text((here/"Civil.lean.in").read_text())
    check_lean(dest, ["yearMono", "edge", "yearBounds", "monthBounds", "era", "yearLength",
                      "reconstruct", "calendar", "encodeBounds", "decodeBounds", "startMono", "recover"])
    return claims
