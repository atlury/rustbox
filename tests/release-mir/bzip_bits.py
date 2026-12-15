"""Match each basic block, including error and bounds edges, before using
the MSB-first queue model. Only storage lifetime markers are discarded.
"""
import re
from values import bodies, check_lean, declarations, here, instructions


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("compcol-")]
    layouts = declarations(out / (arch+".types"))[path.stem]
    for kind, fields in (("Reader", "buf bit_pos"), ("Writer", "out acc nbits last_n")):
        if layouts["bzip2::bits::Bit"+kind] != [["named "+fields]]:
            raise ValueError(kind)
    text = path.read_text()
    prefix = r"bzip2::bits::<impl at engines/compcol/src/bzip2/bits\.rs:[\d: ]+>::"
    defs = [(i, s, b) for i, s, b in bodies(text) if re.match("fn "+prefix, s)]
    empty, = re.findall("^const "+prefix+r"peek32::promoted\[0\]: &\[u8; 0\] = \{\n(.*?)^}", text, re.M|re.S)
    if instructions(empty) != [["_1 = [];", "_0 = &_1;", "return;"]]:
        raise ValueError("peek32 fallback")
    shapes = (here/"bzip_bits.mir.in").read_text().strip()
    for name, field in zip("buf pos out acc bits last".split(),
                           ("0: &[u8]", "1: usize", "0: alloc::vec::Vec<u8>", "1: u64", "2: u32", "3: u32")):
        shapes = shapes.replace("$"+name, "((*_1)."+field+")")
    shapes = shapes.replace("$bounds", "index out of bounds: the length is {} but the index is {}")
    shapes = re.sub(r"\bR\b", "bzip2::bits::BitReader::<'_>", shapes)
    shapes = re.sub(r"\bW\b", "bzip2::bits::BitWriter", shapes)
    shapes = re.sub(r" =>(\d+)", r" -> [return: bb\1, unwind unreachable];", shapes)
    shapes = re.sub(r"(success: bb\d+)$", r"\1, unwind unreachable];", shapes, flags=re.M)
    hits, params = {}, {}
    for section in shapes.split("\n\n"):
        header, *blocks = section.splitlines()
        proof, signature = header.split(" ", 1)
        (i, s, body), = [row for row in defs if row[1].endswith("::"+signature+" {")]
        actual = [" ".join(bb) for bb in instructions(body)]
        if len(actual) != len(blocks):
            raise ValueError((signature, len(actual)))
        for j, (spec, block) in enumerate(zip(blocks, actual)):
            pattern = re.sub(r"@(\w+)@", r"(?P<\1>[0-9]+)", re.escape(spec))
            m = re.fullmatch(pattern, block)
            if not m or params.keys() & m.groupdict().keys():
                raise ValueError((signature, j, block, spec))
            params.update(m.groupdict())
        hits[path.name, text.count("\n", 0, i)+1, s] = "bzip_bits", proof
    src = (here/"bzip_bits.lean.in").read_text()
    if len(hits) != 20 or set(re.findall(r"@(\w+)@", src)) != params.keys():
        raise ValueError(("bzip2 contracts", len(hits), params))
    src = re.sub(r"@(\w+)@", lambda m: params[m[1]], src)
    names = [*dict.fromkeys(p for _, p in hits.values()), "shortRead", "shortPair", "codeSpace", "bound", "committed"]
    dest = out / (arch+"-bzip-bits.lean")
    dest.write_text(src + "".join(f"#print axioms Checked.{n}\n" for n in names))
    check_lean(dest, names)
    return hits
