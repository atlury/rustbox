"""Relate the complete zipped and two-cursor MIR loops to Transfer.lean.in."""
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations


def zipped(byte):
    ty = "u8" if byte else "u64"
    # The array-to-slice coercion in copy_short adds one local.
    setup = "_6 = copy _1 as &mut [u8] (PointerCoercion(Unsize, Implicit)); _5 = slice::<impl [u8]>::iter_mut(move _6)" if byte else \
            "_5 = core::slice::<impl [u64]>::iter_mut(move _1)"
    it, nxt, arg, tag, dst, val, src = (f"_{i+byte}" for i in range(6, 13))
    pair = f"(&mut {ty}, &{ty})"
    zip_ty = f"Zip<core::slice::IterMut<'_, {ty}>, core::slice::Iter<'_, {ty}>>"
    put = f"copy {val}" if byte else f"BitOr(copy (*{dst}), copy {val})"
    return f"""{setup} =>
_4 = <core::slice::IterMut<'_, {ty}> as Iterator>::zip::<&[{ty}]>(move _5, move _2) =>
_3 = <{zip_ty} as IntoIterator>::into_iter(move _4) =>
{it} = move _3; goto -> bb4;
{arg} = &mut {it}; {nxt} = <{zip_ty} as Iterator>::next(move {arg}) =>
{tag} = discriminant({nxt}); switchInt(move {tag}) -> [0: bb8, 1: bb7, otherwise: bb6];
unreachable;
{dst} = copy ((({nxt} as Some).0: {pair}).0: &mut {ty}); {src} = no_retag copy ((({nxt} as Some).0: {pair}).1: &{ty}); {val} = copy (*{src}); (*{dst}) = {put}; goto -> bb4;
return;"""


def guard(flag, size, idx, block):
    return (f'assert(move {flag}, "index out of bounds: the length is {{}} but the index is {{}}", '
            f'{size}, copy {idx}) -> [success: bb{block}, unwind unreachable];')


def drain(header):
    # Header comparisons widen the u8 cursor. Trailer comparisons use u8.
    n, slot = (10, 4) if header else (8, 6)
    cur = f"((*_1).{slot}: u8)"
    size = f"const {n}_usize"
    start = f"_6 = copy {cur}; _5 = move _6 as usize (IntToInt); _4 = Lt(move _5, {size});" if header else \
            f"_5 = copy {cur}; _4 = Lt(move _5, const 8_u8);"
    end = f"_17 = copy {cur}; _16 = move _17 as usize (IntToInt); _0 = Eq(move _16, {size});" if header else \
          f"_15 = copy {cur}; _0 = Eq(move _15, const 8_u8);"
    flag, pos, cap, val, i, off, ok, j, fits = (f"_{k+header}" for k in range(6, 15))
    return f"""goto -> bb1;
{start} switchInt(move _4) -> [0: bb7, otherwise: bb2];
{pos} = copy (*_3); {cap} = PtrMetadata(copy _2); {flag} = Lt(move {pos}, copy {cap}); switchInt(move {flag}) -> [0: bb6, otherwise: bb3];
{off} = copy {cur}; {i} = move {off} as usize (IntToInt); {ok} = Lt(copy {i}, {size}); {guard(ok, size, i, 4)}
{val} = copy ((*_1).{slot-1}: [u8; {n}])[{i}]; {j} = copy (*_3); {fits} = Lt(copy {j}, copy {cap}); {guard(fits, 'copy '+cap, j, 5)}
(*_2)[{j}] = move {val}; (*_3) = Add(copy (*_3), const 1_usize); {cur} = Add(copy {cur}, const 1_u8); goto -> bb1;
goto -> bb8;
goto -> bb8;
{end} return;"""


fill = f"""goto -> bb1;
_6 = copy ((*_1).2: u8); _5 = move _6 as usize (IntToInt); _8 = copy ((*_1).3: u8); _7 = move _8 as usize (IntToInt); _4 = Lt(move _5, move _7); switchInt(move _4) -> [0: bb7, otherwise: bb2];
_10 = copy (*_3); _11 = PtrMetadata(copy _2); _9 = Lt(move _10, copy _11); switchInt(move _9) -> [0: bb6, otherwise: bb3];
_13 = copy (*_3); _14 = Lt(copy _13, copy _11); {guard('_14', 'copy _11', '_13', 4)}
_12 = copy (*_2)[_13]; _16 = copy ((*_1).2: u8); _15 = move _16 as usize (IntToInt); _17 = Lt(copy _15, const 12_usize); {guard('_17', 'const 12_usize', '_15', 5)}
((*_1).1: [u8; 12])[_15] = move _12; ((*_1).2: u8) = Add(copy ((*_1).2: u8), const 1_u8); (*_3) = Add(copy (*_3), const 1_usize); goto -> bb1;
goto -> bb8;
goto -> bb8;
_18 = copy ((*_1).2: u8); _19 = copy ((*_1).3: u8); _0 = Eq(move _18, move _19); return;"""

patterns = {
    "binbun_x86": {"copy_short": ("(_1: &mut [u8; 32], _2: &[u8]) -> () {", zipped(True))},
    "lilytub_lalr": {"union_slice": ("(_1: &mut [u64], _2: &[u64]) -> () {", zipped(False))},
    "compcol": {
        "drain_header": ("(_1: &mut full::Encoder, _2: &mut [u8], _3: &mut usize) -> bool {", drain(True)),
        "drain_trailer": ("(_1: &mut full::Encoder, _2: &mut [u8], _3: &mut usize) -> bool {", drain(False)),
        "fill_accum": ("(_1: &mut frame::Decoder, _2: &[u8], _3: &mut usize) -> bool {", fill)},
}


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    hits, names = {}, set()
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in patterns:
            continue
        if crate == "compcol":
            for ty, i, fields in (("gzip::full::Encoder", 3, "header header_idx trailer trailer_idx"),
                                  ("lz4::frame::Decoder", 1, "accum accum_len accum_need")):
                (layout,), = tables[path.stem][ty]
                if layout.split()[i+1:i+1+len(fields.split())] != fields.split():
                    raise ValueError(ty)
        text = path.read_text()
        for pos, sig, body in bodies(text):
            name = sig[3:].partition("(")[0].split("::")[-1]
            if name not in patterns[crate]:
                continue
            signature, pattern = patterns[crate][name]
            if not sig.endswith(signature) or capture(pattern, graph(body)) is None:
                raise ValueError(sig)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "transfer", name
            names.add(name)
    if len(hits) != 5 or len(names) != 5:
        raise ValueError(hits)
    dest = out/(arch+"-transfer.lean")
    dest.write_text(Path(__file__).with_name("Transfer.lean.in").read_text())
    check_lean(dest, ["transferSpec", "bounds", *sorted(names)])
    print(arch, len(hits), "bounded transfer loops")
    return hits
