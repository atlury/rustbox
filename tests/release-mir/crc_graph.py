"""Exact release MIR graphs for the two CRC-32 slicing-by-eight folds.

The caller binds signatures, table allocation identities and table contents.
Local and block numbers refer to rustc's emitted graph after values.instructions.
"""
import re


def _call(expr, target):
    return f"{expr} -> [return: bb{target}, unwind unreachable];"


def _index(index, test, target):
    return [f"_{index} = move _{index+1} as usize (IntToInt);",
            f"_{test} = Lt(copy _{index}, const 256_usize);",
            f'assert(move _{test}, "index out of bounds: the length is {{}} but the index is {{}}", '
            f"const 256_usize, copy _{index}) -> [success: bb{target}, unwind unreachable];"]


def _word_byte(i):
    return f"copy (*_11)[{i} of {i+1}];"


def _raw(msb, alloc):
    table = f"const {{{alloc}: &[[u32; 256]; 8]}};"
    endian, shift = ("be", "Shl") if msb else ("le", "Shr")
    g = [
        [_call("_5 = core::slice::<impl [u8]>::as_chunks::<8>(move _2)", 1)],
        ["_3 = copy (_5.0: &[[u8; 8]]);", "_4 = copy (_5.1: &[u8]);",
         _call("_6 = <&[[u8; 8]] as IntoIterator>::into_iter(move _3)", 2)],
        ["_7 = move _6;", "goto -> bb3;"],
        ["_9 = &mut _7;", _call("_8 = <core::slice::Iter<'_, [u8; 8]> as Iterator>::next(move _9)", 4)],
        ["_10 = discriminant(_8);", "switchInt(move _10) -> [0: bb7, 1: bb6, otherwise: bb5];"],
        ["unreachable;"],
        ["_11 = copy ((_8 as Some).0: &[u8; 8]);",
         *(f"_{15+i} = {_word_byte(i)}" for i in range(4)),
         "_14 = [move _15, move _16, move _17, move _18];",
         _call(f"_13 = core::num::<impl u32>::from_{endian}_bytes(move _14)", 8)],
        [_call("_60 = <&[u8] as IntoIterator>::into_iter(move _4)", 17)],
        ["_12 = BitXor(move _13, move _1);", f"_26 = {table}"],
    ]

    # bb8..16. The first four indices consume the state-mixed word (_12).
    # The rest are bytes of the original chunk. Row 7-i advances byte i
    # through all later lanes. Each read follows its own bounds assertion.
    for i, (value, index) in enumerate(((25, 27), (30, 31), (35, 36), (40, 41),
                                       (44, 45), (48, 49), (52, 53), (56, 57))):
        test = index + 2
        if i >= 4:
            g[-1].append(f"_{index+1} = {_word_byte(i)}")
        else:
            offset = 8 * (3-i if msb else i)
            src = "copy _12"
            if offset:
                tmp = index + (1 if offset == 24 else 2)
                g[-1].append(f"_{tmp} = Shr(copy _12, const {offset}_i32);")
                src, test = f"move _{tmp}", tmp+1
            if offset != 24:
                g[-1].append(f"_{index+1} = BitAnd({src}, const 255_u32);")
        g[-1].extend(_index(index, test, 9+i))
        g.append([f"_{value} = copy (*_26)[{7-i} of {8-i}][_{index}];"])
        if i:
            dst = 1 if i == 7 else 25-i
            g[-1].append(f"_{dst} = BitXor(move _{26-i}, move _{value});")
    g[-1].append("goto -> bb3;")

    # bb17 onward. Only the reflected path calls From<u8> before indexing.
    tail = ["_75 = no_retag copy ((_62 as Some).0: &u8);", "_65 = copy (*_75);",
            "_67 = copy _1;", f"_66 = {shift}(move _67, const 8_i32);", f"_69 = {table}"]
    g.extend([
        ["_61 = move _60;", "goto -> bb18;"],
        ["_63 = &mut _61;", _call("_62 = <core::slice::Iter<'_, u8> as Iterator>::next(move _63)", 19)],
        ["_64 = discriminant(_62);", "switchInt(move _64) -> [0: bb21, 1: bb20, otherwise: bb5];"],
        tail,
        ["_0 = copy _1;", "return;"],
    ])
    if msb:
        tail.extend(["_73 = Shr(move _1, const 24_i32);", "_72 = move _73 as u8 (IntToInt);",
                     "_71 = BitXor(move _72, copy _65);"])
    else:
        tail.append(_call("_73 = <u32 as From<u8>>::from(move _65)", 22))
        tail = ["_72 = BitXor(move _1, move _73);", "_71 = BitAnd(move _72, const 255_u32);"]
        g.append(tail)
    tail.extend(_index(70, 74, len(g)))
    g.append(["_68 = copy (*_69)[0 of 1][_70];", "_1 = BitXor(move _66, move _68);", "goto -> bb18;"])
    return g


def verify(name, graph, alloc=None):
    if name == "crc32_ieee" and alloc is None:
        expected = [[_call("_2 = crc32_ieee_raw(const u32::MAX, move _1)", 1)],
                    ["_0 = Not(move _2);", "return;"]]
    elif name in ("crc32_ieee_raw", "crc32_msb_raw") and re.fullmatch(r"alloc[0-9]+", alloc or ""):
        expected = _raw(name == "crc32_msb_raw", alloc)
    else:
        raise ValueError((name, alloc))
    if graph != expected:
        raise ValueError(f"{name}: unrecognized release MIR graph")


def _builder(width, forward, ctfe):
    """Emit one graph schema, allocating temporaries in MIR declaration order."""
    last = 1  # _0 = return, _1 = polynomial

    def local():
        nonlocal last
        last += 1
        return f"_{last}"

    def unit():
        return [f"{local()} = const ();"] if ctfe else []

    def guard(counter, limit, done):
        test, tmp = local(), local()
        return [f"{tmp} = copy {counter};", f"{test} = Lt(move {tmp}, const {limit});",
                f"switchInt(move {test}) -> [0: bb{done}, otherwise: bb{len(g)+1}];"]

    def bound(block, index, limit="256_usize"):
        test = local()
        block.extend([f"{test} = Lt({index}, const {limit});",
                      f'assert(move {test}, "index out of bounds: the length is {{}} but the index is {{}}", '
                      f'const {limit}, {index}) -> [success: bb{len(g)+1}, unwind unreachable];'])
        g.append(block)

    def checked_copy(src, limit="256_usize", init=()):
        tmp = local()
        bound([*init, f"{tmp} = copy {src};"], f"copy {tmp}", limit)
        return tmp

    def first_row(block):
        if ctfe:
            row = local()
            bound([*block, f"{row} = const 0_usize;"], f"copy {row}", "SLICES")
            return f"[{row}]"
        bound(block, "const 0_usize", "SLICES")
        return "[0 of 1]"

    def advance(counter, target, typ="usize"):
        return [f"{counter} = Add(copy {counter}, const 1_{typ});", *tick, f"goto -> bb{target};"]

    def temp(block, src, mode="copy"):
        if not ctfe:
            return f"{mode} {src}"
        tmp = local()
        block.append(f"{tmp} = copy {src};")
        return f"move {tmp}"

    # Base row. CTFE retains explicit unit values, copies, and a counter
    # on each loop back edge. The 64-bit builder has just one flat array.
    rows = width == 32
    table = local() if ctfe else "_0"
    first = local() if rows else table
    init = [f"{first} = [const 0_u{width}; 256];"]
    if rows:
        init.append(f"{table} = [move {first}; SLICES];")
    i = local()
    end_base = unit()
    tick = unit() + ["ConstEvalCounter;"] if ctfe else []
    g = [[*init, f"{i} = const 0_usize;", "goto -> bb1;"]]
    g.append(guard(i, "256_usize", 11 if rows else 10))
    c = local()
    cast = local() if forward else c
    tmp, k = local(), local()
    setup = [f"{tmp} = copy {i};", f"{cast} = move {tmp} as u{width} (IntToInt);"]
    if forward:
        setup.append(f"{c} = Shl(move {cast}, const 24_i32);")
    g.append([*setup, f"{k} = const 0_i32;", "goto -> bb3;"])
    end_bits = unit()
    g.append(guard(k, "8_i32", 8))
    result = local()
    nonzero = local() if ctfe else None
    bit, tmp = local(), local()
    mask, op = (1 << 31, "Shl") if forward else (1, "Shr")
    branch = [f"{tmp} = copy {c};", f"{bit} = BitAnd(move {tmp}, const {mask}_u{width});"]
    if ctfe:
        branch.append(f"{nonzero} = Ne(move {bit}, const 0_u{width});")
    pred = f"move {nonzero}" if ctfe else f"copy {bit}"
    g.append([*branch, f"switchInt({pred}) -> [0: bb6, otherwise: bb5];"])

    def shift(dst, block):
        src = temp(block, c, "move")
        block.append(f"{dst} = {op}({src}, const 1_i32);")

    yes, no = [], []
    if not forward:
        poly = temp(yes, "_1")
    shifted = local()
    shift(shifted, yes)
    args = f"move {shifted}, {temp(yes, '_1')}" if forward else f"{poly}, move {shifted}"
    shift(result, no)
    g.extend([[*yes, f"{result} = BitXor({args});", "goto -> bb7;"], [*no, "goto -> bb7;"],
              [f"{c} = move {result};", *advance(k, 3, "i32")]])

    def end_loop():
        # CTFE reserves locals of types (!, (), !) at loop exits.
        nonlocal last
        if ctfe:
            last += 3

    end_loop()
    src = temp(end_bits, c, "move")
    row = first_row(end_bits) if rows else ""
    col = checked_copy(i, init=() if rows else end_bits)
    g.append([f"{table}{row}[{col}] = {src};", *advance(i, 1)])
    done = [f"_0 = copy {table};", "return;"] if ctfe else ["return;"]
    if not rows:
        return g + [[*end_base, *done]]

    # Each subsequent row advances the previous row through one zero byte.
    end_loop()
    s = local()
    g.append([*end_base, f"{s} = const 1_usize;", "goto -> bb12;"])
    end_rows = unit()
    g.append(guard(s, "SLICES", 23))
    j = local()
    g.append([f"{j} = const 0_usize;", "goto -> bb14;"])
    end_cols = unit()
    g.append(guard(j, "256_usize", 22))
    prev, row, tmp = local(), local(), local()
    bound([f"{tmp} = copy {s};", f"{row} = Sub(move {tmp}, const 1_usize);"], f"copy {row}", "SLICES")
    col = checked_copy(j)
    block = [f"{prev} = copy {table}[{row}][{col}];"]
    shifted = local()
    src = temp(block, prev)
    block.append(f"{shifted} = {op}({src}, const 8_i32);")
    lookup = local()
    base = first_row(block)
    index, byte = local(), local()
    block = []
    src = temp(block, prev)
    get_byte = f"Shr({src}, const 24_i32)" if forward else f"BitAnd({src}, const 255_u32)"
    bound([*block, f"{byte} = {get_byte};", f"{index} = move {byte} as usize (IntToInt);"], f"copy {index}")
    row = checked_copy(s, "SLICES", [f"{lookup} = copy {table}{base}[{index}];"])
    col = checked_copy(j)
    return g + [[f"{table}[{row}][{col}] = BitXor(move {shifted}, move {lookup});", *advance(j, 14)],
                [*end_cols, *advance(s, 12)], [*end_rows, *done]]


def verify_builder(name, graph, ctfe):
    if name not in ("build_reflected_u32", "build_forward_u32", "build_reflected_u64"):
        raise ValueError(name)
    if graph != _builder(int(name[-2:]), name == "build_forward_u32", ctfe):
        raise ValueError(f"{name}: unrecognized builder MIR graph")
