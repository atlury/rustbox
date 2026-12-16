"""Check little-endian multiword integer operations in the factor engine."""
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations

base = Path(__file__).with_name("Limbs.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))
proofs = {"one": "one", "from_u64": "fromWord", "from_u128": "fromWide",
          "trim": "trimSpec", "mul_add_u64": "mulAddSpec", "div_rem_u64": "divRem", "pow10": "pow10"}


def validate(arch, files, out):
    hits = {}
    tables = declarations(out/(arch+".types"))
    for path in files:
        if not path.name.startswith("rustbox_primitive_core-"):
            continue
        if tables[path.stem]["factor::BigUint"] != [["named limbs"]]:
            raise ValueError("factor limbs")
        text = path.read_text()
        for pos, sig, body in bodies(text):
            if sig not in rules:
                continue
            if capture(rules[sig], graph(body)) is None:
                raise ValueError(sig)
            name = sig.partition("(")[0].split("::")[-1]
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "limbs", proofs[name]
    if {sig for _, _, sig in hits} != set(rules) or len(hits) != 7:
        raise ValueError(hits)
    dest = out/(arch+"-limbs.lean")
    dest.write_text(base.with_name("Limbs.lean.in").read_text())
    check_lean(dest, ["one", "fromWord", "fromWide", "trimSpec", "trimmed", "carry", "productSpec",
                      "mulAddSpec", "divideStep", "divideSpec", "divRem", "powerSpec", "pow10"])
    print(arch, len(hits), "multiword integer operations")
    return hits
