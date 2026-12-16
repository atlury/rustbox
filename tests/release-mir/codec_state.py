"""Bind codec state transitions to complete release graphs and expanded field names."""
from pathlib import Path
import re
import abi
from values import bodies, declarations, check_lean
from sys_calls import check

here = Path(__file__).parent
layouts = {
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
    check(len(hits) == 59 and len(set(hits.values())) == 55, "codec state coverage")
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


def sequences(arch, files, out):
    decls = declarations(out/(arch+".types"))
    core, decoder = (next(p for p in files if p.name.startswith(name+"-"))
                     for name in ("zrip_core", "zrip_decode"))
    text, code = core.read_text(), decoder.read_text()
    for k, n in (("LL", 9), ("ML", 9), ("OF", 8)):
        check(text.count(f"const {k}_MAX_ACCURACY_LOG: u8 = const {n}_u8;") == 1, k)
    fields = [["named base_line num_bits extra_bits baseline_value"]]
    table = decls[decoder.stem]
    check(decls[core.stem]["fse::FseSeqDecodeEntry"] == table["seq_table::SeqEntry"] == fields, "entry")
    check(table["seq_table::SeqTable"] == [["named initialized data"]], "sequence layout")
    check(table["seq_table::BitCount"] == [[f"B{i}", str(i), "unit"] for i in range(32)], "bit counts")
    init, = re.findall(r"^const seq_table::<impl at [^>]+>::ALL: \[BitCount; 32\] = \{\n(.*?)^}", code, re.M | re.S)
    entries = " ".join(f"_{i+1} = BitCount::B{i};" for i in range(32))
    values = ", ".join(f"move _{i+1}" for i in range(32))
    check(abi.graph(init) == f"{entries} _0 = [{values}]; return;", "bit count order")

    pending, hits = {}, {}
    for item in (here/"Sequences.mir.in").read_text().strip().split("\n\n"):
        name, mode, sig = item.split("\n", 1)[0].split(" ", 2)
        key = decoder if sig.startswith("fn seq_table::") else core, sig, mode == "ctfe"
        check(key not in pending and mode in ("ctfe", "runtime"), sig)
        pending[key] = name, item.split("\n", 1)[1]
    for path, data in ((core, text), (decoder, code)):
        for pos, sig, body in bodies(data):
            key = path, sig, data.endswith("// MIR FOR CTFE\n", 0, pos)
            if key in pending:
                claim, expected = pending[key]
                check(abi.graph(body) == expected, key)
                pending[key] = None, None
                if claim != "constructor":  # Already counted in ordered calls.
                    hits[path.name, data.count("\n", 0, pos)+1, sig] = "sequences", claim
    check(len(hits) == 16 and len(pending) == 18 and not any(x[0] for x in pending.values()), "sequence coverage")
    dest = out/(arch+"-sequences.lean")
    dest.write_text((here/"Sequences.lean.in").read_text())
    check_lean(dest, ["accuracy", "workspace", "fits", "bitCount", "widen", "convert", "emptyTable",
                      "clonePrefix", "update"])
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
