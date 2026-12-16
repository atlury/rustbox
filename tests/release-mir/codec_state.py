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
        sig = "fn "+header+" {"
        group = groups[sig]
        check(len(group) == (2 if name in ("adler", "crc", "bitWriter", "maxDict") else 1), sig)
        pos, body = group.pop(0)
        fields = abi.capture(pattern, abi.graph(body))
        check(fields is not None and params.keys().isdisjoint(fields), name)
        params.update(fields)
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "codec_state", "codec_"+name
    check(len(hits) == len(set(hits.values())) == 51, "codec state coverage")
    return params, hits


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("compcol-")]
    params, hits = extract(path, out, arch)
    params["adlerRef"] = {"aarch64": "lanes", "x86_64": "swar"}[arch]
    lean = (here/"CodecState.lean.in").read_text()
    check(set(re.findall(r"@(\w+)@", lean)) == params.keys(), "codec parameters")
    proofs = [name for _, name in hits.values()]
    dest = out/(arch+"-codec-state.lean")
    dest.write_text(re.sub(r"@(\w+)@", lambda m: params[m[1]], lean) +
                    "".join("#print axioms "+p+"\n" for p in proofs)+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "codec state and cost contracts")
    return hits
