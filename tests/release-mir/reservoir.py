"""Check bit-buffer operations in the DEFLATE and Zstandard codecs."""
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations

base = Path(__file__).with_name("Reservoir.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))
proofs = {"drain_trailing_bytes": "trailing", "refill": "refill", "put": "write",
          "write_bits": "write", "flush_remaining": "flush"}


def validate(arch, files, out):
    hits = {}
    tables = declarations(out/(arch+".types"))
    for path in files:
        if not path.name.startswith(("compcol-", "zrip_core-")):
            continue
        layouts = {"bitstream::writer::BitWriter": "buf bits bits_used pos"}
        if path.name.startswith("compcol-"):
            layouts = {"bits::BitReader": "acc nbits", "deflate::encoder::BitWriter": "acc nbits"}
            if not tables[path.stem]["deflate::decoder::Decoder"][0][0].startswith("named bit_reader "):
                raise ValueError("DEFLATE decoder input field")
        for ty, fields in layouts.items():
            if tables[path.stem][ty] != [["named "+fields]]:
                raise ValueError(ty)
        text = path.read_text()
        for pos, sig, body in bodies(text):
            if sig not in rules:
                continue
            if capture(rules[sig], graph(body)) is None:
                raise ValueError(sig)
            name = sig.partition("(")[0].split("::")[-1]
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "reservoir", proofs[name]
    if {sig for _, _, sig in hits} != set(rules) or len(hits) != 5:
        raise ValueError(hits)
    shared = base.with_name("emission.lean.in").read_text()
    dest = out/(arch+"-reservoir.lean")
    dest.write_text("import Std\nnamespace Checked\n" + shared[shared.index("def drain ("):shared.index("def direct (")]
                    + base.with_name("Reservoir.lean.in").read_text())
    check_lean(dest, ["guarded", "consumed", "flushBytes", "appendBits", "remaining", "splitBytes", "write", "trailing", "flush", "refill"])
    print(arch, len(hits), "bit-buffer operations")
    return hits
