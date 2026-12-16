"""Bind codec state transitions to complete release graphs and expanded field names."""
from pathlib import Path
import re
import abi
from numeric import table_words
from values import bodies, declarations, check_lean
from sys_calls import check

here = Path(__file__).parent
layouts = {
    "finder": "deflate::lz77::MatchFinder",
    "tree": "lzma::match_finder::BinTree",
    "adler": "checksum::Adler32",
    "inflateConfig": "deflate::decoder::DecoderConfig",
    "inflate": "deflate::decoder::Decoder",
    "deflateConfig": "deflate::encoder::EncoderConfig",
    "deflate": "deflate::encoder::Encoder",
    "zlibConfig": "zlib::DecoderConfig",
    "zlib": "zlib::Decoder",
    "gzip": "gzip::full::Decoder",
    "gzipEnc": "gzip::full::Encoder",
    "stream": "lzma2_internal::lzma2_encoder::Lzma2StreamEncoder",
    "core": "lzma::engine::LzmaEncCore",
    "xz": "xz::Decoder",
    "fast": "lz4::block::FastTable",
    "lz4": "lz4::frame::Decoder",
    "bzip": "bzip2::decoder::Decoder",
}


def extract(path, out, arch):
    text = path.read_text()
    table = declarations(out/(arch+".types"))[path.stem]
    check(table["deflate::decoder::DecState"][0] == ["BlockHeader", "0", "unit"], "block header")
    check(table["zlib::DecPhase"][2] == ["NeedDict", "2", "unit"], "dictionary phase")
    check("const STREAM_FLAGS_CHECK_CRC32: u8 = const 1_u8;" in text, "CRC32 check")
    for ty, name in (("u64", "MIN_DICT_SIZE"), ("u32", "MIN_ENCODER_DICT_SIZE")):
        check(text.count(f"const {name}: {ty} = const 4096_{ty};") == 1, name)
    for name, expected in (
        (r"zlib::<impl at [^>]+>::needs_dictionary::promoted\[0\]", "zlib::DecPhase::NeedDict"),
        (r"build_stream_header::promoted\[0\]", "const xz::STREAM_FLAGS"),
        ("STREAM_FLAGS", "[const 0_u8, const xz::STREAM_FLAGS_CHECK_CRC32]"),
    ):
        body, = re.findall(r"^const "+name+r": [^\n]+ = \{\n(.*?)^}", text, re.M | re.S)
        check(abi.graph(body) == ("_0 = "+expected if name == "STREAM_FLAGS" else
                                  "_1 = "+expected+"; _0 = &_1")+"; return;", name)

    def field(m):
        ty, name = m.groups()
        [record], = table[layouts[ty]]
        tag, *fields = record.split()
        check(tag == "named" and fields.count(name) == 1, m[0])
        return str(fields.index(name))

    groups = {}
    for pos, sig, body in bodies(text):
        groups.setdefault(sig, []).append((pos, body))
    patterns = (here/"CodecState.mir.in").read_text()
    patterns = re.sub(r"\$(\w+)\.(\w+)", field, patterns)
    params, hits = {}, {}
    strategies = ("Default", "Filtered", "HuffmanOnly", "Rle", "Fixed")
    check(table["deflate::encoder::Strategy"] == [[k, str(i), "unit"] for i, k in enumerate(strategies)], "XFL")
    for prefix, n in (("LENGTH", 29), ("DIST", 30)):
        for suffix, width in (("BASE", 16), ("EXTRA", 8)):
            key = prefix+"_"+suffix
            header = f"const {key}: [u{width}; {n}] = {{\n"
            check(text.count(header) == 1, key)
            graph = abi.graph(text.split(header)[1].partition("\n}")[0]+"\n")
            values = re.findall(rf"const ([0-9]+)_u{width}", graph)
            seq = ", ".join(f"const {x}_u{width}" for x in values)
            check(len(values) == n and graph == f"_0 = [{seq}]; return;", key)
            params[key] = "["+", ".join(values)+"]"
    for item in patterns.strip().split("\n\n"):
        name, graph = item.split(" ", 1)
        header, pattern = graph.split("\n", 1)
        if name == "const":
            body, = re.findall(r"^const "+header+r": [^\n]+ = \{\n(.*?)^\}", text, re.M | re.S)
            check(abi.graph(body.replace("bb6 (cleanup):", "bb6:")) == pattern, header)
            continue
        sig = "fn "+header+" {"
        group = groups[sig]
        pattern, paired, other = pattern.partition("\n-- CTFE\n")
        check(len(group) == (2 if paired or name in ("adler", "crc", "bitWriter", "maxDict") else 1), sig)
        pos, body = group.pop(0)
        fields = abi.capture(pattern, abi.graph(body))
        check(fields is not None and params.keys().isdisjoint(fields), name)
        params.update(fields)
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "codec_state", "codec_"+name
        if paired:
            copy, block = group.pop()
            check(not text.endswith("// MIR FOR CTFE\n", 0, pos) and
                  text.endswith("// MIR FOR CTFE\n", 0, copy), name)
            second = abi.capture(pattern if other == "same" else other, abi.graph(block))
            check(second == fields, name)
            hits[path.name, text.count("\n", 0, copy)+1, sig] = "codec_state", "codec_"+name
    check(len(hits) == 65 and len(set(hits.values())) == 61, "codec state coverage")
    return params, hits


def adler(arch, path, out):
    x86 = arch == "x86_64"
    source = path.read_text()
    header, pattern = (here/"Adler.mir.in").read_text().strip().split("\n\n")[x86].split("\n", 1)
    sig = "fn "+header+" {"
    (pos, block), = [(p, b) for p, s, b in bodies(source) if s == sig]
    params = abi.capture(pattern, abi.graph(block))
    shared, arm, intel = re.split(r"^-- (?:ARM64|x86_64)\n", (here/"Adler.lean.in").read_text(), flags=re.M)
    layout = (abi.here/"Words.lean.in").read_text().split("abbrev B :=", 1)[0]
    code = shared + (intel.replace("@layout@", layout) if x86 else arm)
    check(params and set(re.findall(r"@(\w+)@", code)) == params.keys(), sig)
    names = re.findall(r"^theorem (\w+)", code, re.M)
    name = "adler_swar" if x86 else "adler_lanes"
    check(name in names, name)
    dest = out/(arch+"-adler.lean")
    dest.write_text(re.sub(r"@(\w+)@", lambda m: params[m[1]], code) +
                    "".join("#print axioms "+p+"\n" for p in names)+"end Checked\n")
    check_lean(dest, names)
    return {(path.name, source.count("\n", 0, pos)+1, sig): ("adler", name)}


def length_tables(text, consumers):
    # RFC 8878, tables 16 and 17. Integrate widths to obtain consecutive bases.
    proofs, slots = [], {}
    for kind, start, direct, tail in (("LL", 0, 16, [4, *range(6, 17)]),
                                       ("ML", 3, 32, [4, 4, 5, *range(7, 17)])):
        bits = [0]*direct + [1]*4 + [2, 2, 3, 3] + tail
        n = len(bits)
        base = [start]
        for b in bits:
            base.append(base[-1] + (1 << b))
        for key, width, values in (("BITS", 8, bits), ("BASELINE", 32, base[:-1])):
            header = f"static {kind}_{key}_TABLE: [u{width}; {n}] = {{\n"
            seq = ", ".join(f"const {x}_u{width}" for x in values)
            check(text.count(header) == 1 and abi.graph(text.split(header)[1].partition("\n}")[0]+"\n") ==
                  f"_0 = [{seq}]; return;", header)
        for path, data in consumers:
            slot, actual = table_words(data, kind+"_BASELINE_TABLE", 4*n, 4)
            check(actual == base[:-1] and (path, slot) not in slots, kind)
            slots[path, slot] = kind
        proofs.append(f"theorem {kind}Lengths : layout (fun i => ({base} : List Nat)[i]?.getD 0) "
                      f"(fun i => ({bits} : List Nat)[i]?.getD 0) {start} {direct} {n-1} {start+131072} := "
                      f"by unfold layout; decide +kernel\n#print axioms {kind}Lengths\n")
    return slots, "".join(proofs)


def length_graph(body, slots):
    value = re.sub(r"\{(alloc\d+): &\[u32;", lambda m: "{"+slots[m[1]]+": &[u32;", abi.graph(body))
    return re.sub(r"DefId\(\d+:\d+ ~ zrip_core\[[a-f0-9]+\]::fse::([LM]L_BITS_TABLE)\)", r"zrip_core::fse::\1", value)


def pair_costs(text):
    body, = re.findall(r"^const ALGO_TIME: \[\[\(u32, u32\); 2\]; 16\] = \{\n(.*?)^}", text, re.M | re.S)
    assignments, pairs = [], []
    for i in range(1, 49, 3):
        for j in (i+1, i+2):
            assignments.append(f"_{j} = (const @a{j}@_u32, const @b{j}@_u32);")
        assignments.append(f"_{i} = [move _{i+1}, move _{i+2}];")
    cells = ", ".join(f"move _{j}" for j in range(1, 49, 3))
    fields = abi.capture(" ".join(assignments)+f" _0 = [{cells}]; return;", abi.graph(body))
    check(fields is not None, "Huffman cost rows")
    for i in range(1, 49, 3):
        pairs.append("("+", ".join(fields[k+str(j)] for j in (i+1, i+2) for k in "ab")+")")
    return "["+", ".join(pairs)+"]"


def sequences(arch, files, out):
    decls = declarations(out/(arch+".types"))
    (core,), (decoder,), (encoder,) = ([p for p in files if p.name.startswith("zrip_"+name+"-")]
                                      for name in ("core", "decode", "encode"))
    text, code = core.read_text(), decoder.read_text()
    for k, n in (("LL", 9), ("ML", 9), ("OF", 8)):
        check(text.count(f"const {k}_MAX_ACCURACY_LOG: u8 = const {n}_u8;") == 1, k)
    enc = decls[encoder.stem]
    for ty, order in (
        ("LevelParams", "strategy window_log hash_log chain_log search_log min_match target_length search_strength force_raw_literals"),
        ("DfastSkip", "enabled sparse"),
        ("BlockPolicy", "custom_tables max_literal_entropy_fp8 max_matched_literal_entropy_fp8"),
    ):
        check(enc["strategy::"+ty] == [["named "+order]], ty)
    check(decls[core.stem]["fse::FseDecodeEntry"] == [["named base_line num_bits symbol"]], "FSE cell")
    check(decls[decoder.stem]["literals::LiteralsAt"] ==
          [["Buffer", "0", "tuple 0"], ["Block", "1", "named start len"]], "literal counts")
    fields = [["named base_line num_bits extra_bits baseline_value"]]
    table = decls[decoder.stem]
    check(decls[core.stem]["fse::FseSeqDecodeEntry"] == table["seq_table::SeqEntry"] == fields, "entry")
    check(table["seq_table::SeqTable"] == [["named initialized data"]], "sequence layout")
    check(table["seq_table::BitCount"] == [[f"B{i}", str(i), "unit"] for i in range(32)], "bit counts")
    init, = re.findall(r"^const seq_table::<impl at [^>]+>::ALL: \[BitCount; 32\] = \{\n(.*?)^}", code, re.M | re.S)
    entries = " ".join(f"_{i+1} = BitCount::B{i};" for i in range(32))
    values = ", ".join(f"move _{i+1}" for i in range(32))
    check(abi.graph(init) == f"{entries} _0 = [{values}]; return;", "bit count order")

    consumers = [(decoder, code), (encoder, encoder.read_text())]
    slots, proofs = length_tables(text, consumers)
    pending, hits = {}, {}
    for item in (here/"Sequences.mir.in").read_text().strip().split("\n\n"):
        name, mode, sig = item.split("\n", 1)[0].split(" ", 2)
        path = decoder if sig.startswith("fn seq_table::") or name.endswith("Lengths") else core
        if name == "literalCount":
            path = decoder
        if name in ("lengthCode", "repeatCode", "matchPolicy", "sparse", "smallSearch"):
            path = encoder
        key = path, sig, mode == "ctfe"
        check(key not in pending and mode in ("ctfe", "runtime"), sig)
        pending[key] = name, item.split("\n", 1)[1]
    for path, data in [(core, text), *consumers]:
        offsets = {k: v for (p, k), v in slots.items() if p == path}
        for pos, sig, body in bodies(data):
            key = path, sig, data.endswith("// MIR FOR CTFE\n", 0, pos)
            if key in pending:
                claim, expected = pending[key]
                actual = length_graph(body, offsets) if claim == "lengthCode" or claim.endswith("Lengths") else abi.graph(body)
                check(actual == expected, key)
                pending[key] = None, None
                if claim != "constructor":  # Already counted in ordered calls.
                    hits[path.name, data.count("\n", 0, pos)+1, sig] = "sequences", claim
    check(len(hits) == 29 and len(pending) == 31 and not any(x[0] for x in pending.values()), "sequence coverage")
    dest = out/(arch+"-sequences.lean")
    dest.write_text((here/"Sequences.lean.in").read_text().replace("@costs@", pair_costs(text))+proofs)
    check_lean(dest, ["accuracy", "workspace", "fits", "bitCount", "widen", "convert", "emptyTable",
                      "clonePrefix", "update", "interval", "lengthCode", "repeatCode", "matchPolicy", "sparse",
                      "smallSearch", "literalCount", "putByte", "putEntry", "histogram", "pairs", "LLLengths", "MLLengths"])
    print(arch, len(hits), "weight and sequence table contracts")
    return hits


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("compcol-")]
    params, hits = extract(path, out, arch)
    params["adlerRef"] = {"aarch64": "lanes", "x86_64": "swar"}[arch]
    lean = (here/"CodecState.lean.in").read_text()
    check(set(re.findall(r"@(\w+)@", lean)) == params.keys(), "codec parameters")
    proofs = dict.fromkeys(name for _, name in hits.values())
    dest = out/(arch+"-codec-state.lean")
    dest.write_text(re.sub(r"@(\w+)@", lambda m: params[m[1]], lean) +
                    "".join("#print axioms "+p+"\n" for p in proofs)+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "codec state and cost contracts, Adler and dictionary loops")
    hits.update(adler(arch, path, out))
    hits.update(sequences(arch, files, out))
    return hits
