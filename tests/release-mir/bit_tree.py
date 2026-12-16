"""Bind LZMA tree traversal, price and distance proofs to the four emitted loops."""
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean

base = Path(__file__).with_name("Tree.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))
reverse = next(t for sig, t in rules.items() if sig.startswith("fn bittree_reverse_encode("))
# The price loop uses the same traversal, with a read and a sum at each node.
rules["fn bittree_reverse_price(_1: &[u32; 128], _2: &[u16], _3: u32, _4: u32) -> u32 {"] = (
    "_0 = const 0_u32; " + reverse.replace("&mut (*_2)", "copy (*_2)")
    .replace("RangeEncoder::encode_bit(", "price_bit(")
    .replace("_21 = Shl(", "_0 = Add(copy _0, move _15); _21 = Shl("))
proofs = {"bittree_encode": "treePaths", "bittree_reverse_encode": "treePaths",
          "bittree_reverse_price": "price", "dist_special_encode": "distanceStep"}


def validate(arch, files, out):
    hits = {}
    for path in files:
        if not path.name.startswith("compcol-"):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            if sig not in rules:
                continue
            if capture(rules[sig], graph(body)) is None:
                raise ValueError(sig)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "bit_tree", proofs[sig[3:].partition("(")[0]]
    if {sig for _, _, sig in hits} != set(rules) or len(hits) != 4:
        raise ValueError(hits)
    shared = base.with_name("emission.lean.in").read_text()
    dest = out/(arch+"-tree.lean")
    dest.write_text("import Std\nnamespace Checked\n" + shared[shared.index("def direct ("):shared.index("def window (")]
                    + base.with_name("Tree.lean.in").read_text())
    check_lean(dest, ["directBits", "nextNode", "pathSpec", "slots", "opposite", "bounded",
                      "treePaths", "price", "distanceStep"])
    print(arch, len(hits), "LZMA tree loops")
    return hits
