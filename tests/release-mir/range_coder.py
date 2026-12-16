"""Check the arithmetic and output cache of compcol's LZMA range encoder."""
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations

base = Path(__file__).with_name("Range.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))


def constants(p):
    # Both arms compute both probability candidates before selecting one.
    return f"""({p['total']} = 2048 ∧ {p['total2']} = 2048 ∧ 2^{p['precision']} = 2048) ∧
    (2^{p['up']} = 32 ∧ 2^{p['down']} = 32 ∧ 2^{p['up2']} = 32 ∧ 2^{p['down2']} = 32) ∧
    (2^{p['direct']} = 2 ∧ {p['top']} = 2^24 ∧ 2^{p['scale']} = 256) ∧
    ({p['delay']} = 255 * 2^24 ∧ {p['high']} = 24 ∧ 2^{p['left']} = 256 ∧
      {p['mask']} + 1 = 2^32)"""


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    hits, params = {}, {}
    for path in files:
        if not path.name.startswith("compcol-"):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            name = sig[3:].partition("(")[0].split("::")[-1]
            if name not in rules or not sig.startswith("fn engine::<impl ") or "_1: &mut RangeEncoder" not in sig:
                continue
            if tables[path.stem]["lzma::engine::RangeEncoder"] != [["named low range cache cache_size out"]]:
                raise ValueError("range encoder fields")
            values = capture(rules[name], graph(body))
            if values is None or params.keys() & values.keys() or any(int(v) > 63 for k, v in values.items()
                    if k in ("precision", "up", "down", "up2", "down2", "direct", "scale", "left")):
                raise ValueError(sig)
            params.update(values)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "range_coder", name
    if {n for _, n in hits.values()} != set(rules) or len(hits) != 4:
        raise ValueError(hits)
    dest = out/(arch+"-range.lean")
    dest.write_text(base.with_name("Range.lean.in").read_text().replace("@constants@", constants(params)))
    check_lean(dest, ["parameters", "normalize", "encode_bit", "partition", "encode_direct_bit", "pendingSpec", "shift_low"])
    print(arch, len(hits), "LZMA range transitions")
    return hits
