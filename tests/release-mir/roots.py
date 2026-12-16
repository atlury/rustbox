"""Check integer roots, divisibility, alignment and decimal output buffers."""
import re
from pathlib import Path
from abi import capture, graph
from values import bodies, check_lean, declarations

base = Path(__file__).with_name("Root.mir.in")
rules = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))
proofs = {"isqrt": "large", "isqrt_u128": "small", "decimal": "archive",
          "push_dec": "buffers", "append_u128": "buffers", "append_decimal": "appendDecimal",
          "ext_copies": "purePower", "pad": "padding"}


def validate(arch, files, out):
    hits, seen = {}, set()
    tables = declarations(out/(arch+".types"))
    for path in files:
        if not path.name.startswith(("rustbox_primitive_core-", "rustbox_core-", "rustbox_grep-", "rustbox_primitives-")):
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            key = re.sub(r"(?<=storage_more\.rs):\d+:\d+: \d+:\d+", "", sig)
            if key not in rules:
                continue
            seen.add(key)
            if capture(rules[key], graph(body)) is None:
                raise ValueError(sig)
            name = sig[3:].partition("::{closure")[0].partition("(")[0].split("::")[-1]
            if name == "ext_copies" and "debug g => (*((*_1).0: &u64));" not in body:
                raise ValueError(sig)
            if name == "push_dec" and tables[path.stem]["OutBuf"] != [["named buf"]]:
                raise ValueError(sig)
            if name == "isqrt":
                label = "const "+sig[3:].partition("(")[0]+"::promoted[0]: &core::cmp::Ordering = {"
                expected = ("let mut _0: &core::cmp::Ordering; let mut _1: core::cmp::Ordering; "
                            "bb0: { _1 = Less; _0 = &_1; return; }")
                if text.count(label) != 1 or " ".join(text.split(label)[1].partition("\n}")[0].split()) != expected:
                    raise ValueError(label)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "roots", proofs[name]
    if seen != rules.keys() or len(hits) != len(proofs):
        raise ValueError(hits)
    dest = out/(arch+"-roots.lean")
    dest.write_text(base.with_name("Root.lean.in").read_text())
    check_lean(dest, ["below", "result", "safeSum", "seed", "small", "mask", "large",
                      "digits", "room", "buffers", "archive",
                      "padLength", "regroup", "chunks", "appendDecimal", "purePower", "padding"])
    print(arch, len(hits), "integer roots, divisibility, padding and decimal writes")
    return hits
