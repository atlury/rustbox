"""Match each basic block, including error and bounds edges, before using
the bzip2 bit queue and canonical Huffman models. Only storage lifetime markers are discarded.
"""
import re
from values import bodies, check_lean, declarations, here, instructions


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("compcol-")]
    layouts = declarations(out / (arch+".types"))[path.stem]
    for kind, fields in (("Reader", "buf bit_pos"), ("Writer", "out acc nbits last_n")):
        if layouts["bzip2::bits::Bit"+kind] != [["named "+fields]]:
            raise ValueError(kind)
    encoder = "bzip2::encoder::Encoder"
    fields = ("config work_factor block nblock block_crc in_ch in_len out out_idx header_written "
              "combined_crc bw phase sais_ws l_buf mtf_buf sym_buf")
    if layouts[encoder] != [["named "+fields]] or layouts[encoder+"Config"] != [["named level"]]:
        raise ValueError(encoder)
    text = path.read_text()
    prefix = r"bzip2::bits::<impl at engines/compcol/src/bzip2/bits\.rs:[\d: ]+>::"
    defs = [(i, s, b) for i, s, b in bodies(text) if re.match("fn "+prefix, s)
            or s.startswith(("fn pick_num_tables(", "fn optimize_tables",
                             "fn bzip2::encoder::<impl at engines/compcol/src/bzip2/encoder.rs:"))]
    empty, = re.findall("^const "+prefix+r"peek32::promoted\[0\]: &\[u8; 0\] = \{\n(.*?)^}", text, re.M|re.S)
    if instructions(empty) != [["_1 = [];", "_0 = &_1;", "return;"]]:
        raise ValueError("peek32 fallback")
    shapes = (here/"bzip_bits.mir.in").read_text().strip()
    for name, field in zip("buf pos out acc bits last".split(),
                           ("0: &[u8]", "1: usize", "0: alloc::vec::Vec<u8>", "1: u64", "2: u32", "3: u32")):
        shapes = shapes.replace("$"+name, "((*_1)."+field+")")
    shapes = re.sub(r"\bR\b", "bzip2::bits::BitReader::<'_>", shapes)
    shapes = re.sub(r"\bW\b", "bzip2::bits::BitWriter", shapes)
    for closure, keys in (("optimize_tables::{closure#0}", ["seed"]),
                          ("encode_block::{closure#0}", ["code"]),
                          ("encode_block::{closure#1}", ["parent", "inner"])):
        sig, = [s for _, s, _ in defs if closure+"(" in s]
        spans = re.findall(r"encoder\.rs:([0-9: ]+)}", sig)
        if len(spans) != len(keys):
            raise ValueError(sig)
        for key, span in zip(keys, spans):
            shapes = shapes.replace("rs:$"+key+"}", "rs:"+span+"}")
    hits = contracts(arch, out, path, text, defs, shapes, "bzip_bits", 26,
                     ["shortRead", "shortPair", "codeSpace", "bound", "committed",
                      "row", "costs", "firstMin", "groupIndex", "selectedRow", "output",
                      "shortest", "remainder", "histogram", "validSelectors", "blockPrefix",
                      "bitmap", "lengthRow"])
    if (layouts["bzip2::encoder::Phase"] != [["Accepting", "0", "unit"], ["Flushed", "1", "unit"],
                                             ["Done", "2", "unit"]]
            or layouts["traits::RawProgress"] != [["named consumed written done"]]
            or layouts["bzip2::crc::Crc32"] != [["tuple 0"]]):
        raise ValueError("bzip2 input layout")
    defs = [(i, s, b) for i, s, b in bodies(text)
            if s.startswith(("fn bzip2::encoder::<impl at engines/compcol/src/bzip2/encoder.rs:",
                             "fn bzip2::crc::<impl at engines/compcol/src/bzip2/crc.rs:",
                             "fn emit_run(", "fn rle2_forward_into(", "fn bwt_forward_into(", "fn mtf_forward_into("))]
    hits.update(contracts(arch, out, path, text, defs, (here/"bzip_input.mir.in").read_text().strip(),
                          "bzip_input", 21, ["progress", "predecessor", "reducedRank"]))
    if layouts["bzip2::huffman::DecodeTable"] != [["named base limit perm fast"]]:
        raise ValueError("DecodeTable")
    defs = [(i, s, b) for i, s, b in bodies(text)
            if s.startswith(("fn bzip2::huffman::<impl at engines/compcol/src/bzip2/huffman.rs:",
                             "fn bzip2::encoder::<impl at engines/compcol/src/bzip2/encoder.rs:",
                             "fn build_canonical_", "fn insert(", "fn pop(", "fn add_weights("))]
    shapes = (here/"huffman.mir.in").read_text().strip()
    closure, = [s for _, s, _ in defs if s.startswith("fn build_canonical_lengths::{closure#")]
    span, = re.findall(r"huffman\.rs:([0-9: ]+)}", closure)
    shapes = shapes.replace("rs:$span}", "rs:"+span+"}")
    zipped, = [s for _, s, _ in defs if "::encode_block::{closure#1}(" in s]
    outer, inner = re.findall(r"encoder\.rs:([0-9: ]+)}", zipped)
    shapes = shapes.replace("$outer", outer).replace("$inner", inner)
    tree = contracts(arch, out, path, text, defs, shapes, "huffman", 11,
                     ["extent", "position", "widths", "packing", "bucket", "kraft",
                      "retry", "depthBound", "frequency", "depthStep", "passBound", "retryBound",
                      "leafLengths", "canonical", "interval", "rowBounds", "treeCodes"])
    # The generic cast proof already counts the depth conversion.
    hits.update((k, v) for k, v in tree.items() if k[2] != closure)
    for kind, fields in (("mtf_ops::Encoder", "list pos ranked"), ("mtf_ops::DecodeList", "list"),
                         ("sais::Workspace", "w sa scratch"),
                         ("sais::Direct", "cyc n budget stack keys deep deep_count next depth")):
        if layouts["bzip2::"+kind] != [["named "+fields]]:
            raise ValueError(kind)
    if layouts["bzip2::sais::Types"] != [["tuple 0"]]:
        raise ValueError("suffix types")
    defs = [(i, s, b) for i, s, b in bodies(text)
            if s.startswith(("fn least_rotation", "fn next_byte(", "fn pack_flags(", "fn prev_lms(",
                             "fn mtf_ops::", "fn sais::", "fn sort_rotations", "fn smallest_period(",
                             "fn cyclic_from(", "fn wrap(", "fn key2(", "fn chunk(", "fn bucket_", "fn load_be("))]
    shapes = (here/"rotations.mir.in").read_text().strip()
    for name, keys in (("encode_ranked", ("ahead", "behind")), ("least_rotation", ("minimum", "next")),
                       ("lms_positions", ("words", "lanes", "pop")), ("lms_count", ("count",))):
        for depth, key in enumerate(keys):
            closure = "::{closure#0}" * (depth+1) if name == "lms_positions" else f"::{{closure#{depth}}}"
            sig, = [s for _, s, _ in defs if name+closure+"(" in s]
            # Only the first span names this closure. The return type may name a nested closure.
            span = re.search(r"(?:ops|sais)\.rs:([0-9: ]+)}", sig)[1]
            shapes = shapes.replace("rs:$"+key+"}", "rs:"+span+"}")
    hits.update(contracts(arch, out, path, text, defs, shapes, "rotations", 34,
                          ["prefixTable", "positions", "uniqueRanks", "bias", "limits", "invert",
                           "copyPrefix", "maskBound", "padding", "suffixOrder", "primitive", "scanStep",
                           "restart", "matched", "firstByte", "appendFlags", "slot", "cutoff", "bigLt"]))
    if layouts["bzip2::sais::Scratch"] != [["named types counts bkt radix stack keys deep next depth"]]:
        raise ValueError("suffix scratch")
    defs = [(i, s, b) for i, s, b in bodies(text)
            if s.startswith(("fn sais::", "fn sais_", "fn stage3(", "fn sort_lms_direct(", "fn direct_sort(",
                             "fn split_runs(", "fn find_shift", "fn induce", "fn pos("))]
    shapes = (here/"suffix_sort.mir.in").read_text().strip()
    for key in set(re.findall(r"sais\.rs:\$([a-z_]+-[01])}", shapes)):
        name, depth = key.split("-")
        sig, = [s for _, s, _ in defs if f"{name}::{{closure#{depth}}}(" in s]
        span, = re.findall(r"sais\.rs:([0-9: ]+)}", sig)
        shapes = shapes.replace("rs:$"+key+"}", "rs:"+span+"}")
    suffix = contracts(arch, out, path, text, defs, shapes, "suffix_sort", 24,
                       ["layout", "top", "allCarries", "step", "block", "lexStep", "cachedStep",
                        "separated", "partitionSpace", "shiftLimit", "suffixTypes", "numbering", "rangeNames",
                        "lengthCode", "nameCode", "compact", "cursor", "shortcut", "lifted", "prefixWitness",
                        "dispatch", "predecessorStep", "seeded", "completeScan",
                        "sums", "seedStore", "flatMarker", "activation", "candidateMarker", "disjoint", "nextStore"])
    # The pair-key projection already has a value certificate.
    hits.update((k, v) for k, v in suffix.items() if v[1] != "compareKey")
    return hits


def contracts(arch, out, path, text, defs, shapes, family, count, extra):
    shapes = shapes.replace("$bounds", "index out of bounds: the length is {} but the index is {}")
    def signature_of(i, s):
        prefix = "ctfe " if text.endswith("// MIR FOR CTFE\n", 0, i) else ""
        s = re.sub(r"^fn (?:bzip2::(?:bits|huffman|encoder|crc)|mtf_ops|sais)::<impl at [^>]+>::", "fn ", s)
        return prefix+s[3:-2]

    shapes = re.sub(r" =>(\d+)", r" -> [return: bb\1, unwind unreachable];", shapes)
    shapes = re.sub(r"(success: bb\d+)$", r"\1, unwind unreachable];", shapes, flags=re.M)
    hits, params = {}, {}
    for section in shapes.split("\n\n"):
        header, *blocks = section.splitlines()
        proof, signature = header.split(" ", 1)
        (i, s, body), = [row for row in defs if signature_of(row[0], row[1]) == signature]
        actual = [" ".join(bb) for bb in instructions(body)]
        if len(actual) != len(blocks):
            raise ValueError((signature, len(actual)))
        for j, (spec, block) in enumerate(zip(blocks, actual)):
            pattern = re.sub(r"@(\w+)@", r"(?P<\1>[0-9]+)", re.escape(spec))
            m = re.fullmatch(pattern, block)
            if not m or params.keys() & m.groupdict().keys():
                raise ValueError((signature, j, block, spec))
            params.update(m.groupdict())
        hits[path.name, text.count("\n", 0, i)+1, s] = family, proof
    src = (here/(family+".lean.in")).read_text()
    if len(hits) != count or set(re.findall(r"@(\w+)@", src)) != params.keys():
        raise ValueError(("bzip2 contracts", len(hits), params))
    src = re.sub(r"@(\w+)@", lambda m: params[m[1]], src)
    names = [*dict.fromkeys(p for _, p in hits.values()), *extra]
    dest = out / (arch+"-"+family.replace("_", "-")+".lean")
    dest.write_text(src + "".join(f"#print axioms Checked.{n}\n" for n in names))
    check_lean(dest, names)
    return hits
