"""Check maximal prefix, significant limb and terminal width loops."""
import json
from pathlib import Path
from abi import capture, graph
from bindings import captures
from values import bodies, check_lean, declarations

families = {
    "rustbox_bc": ("skip_seps", "skip_nls"),
    "rustbox_fetch": ("active_limbs",),
    "rustbox_primitive_core": ("trim_vec", "display_width"),
    "rustbox_primitives": ("width", "scan_word_end", "jsonSpace"),
}
layouts = {
    "rustbox_bc": ("parser::BcParser", 2, ["pos"]),
    "rustbox_fetch": ("tls13::EcUint", 0, ["limbs"]),
    "rustbox_primitives": ("fmt::parasplit::WordSplit", 1, ["bytes", "length"]),
    "rustbox_primitive_core": ("mcel::Mcel", 1, ["len", "width"]),
}


def expected(name, table):
    if name.startswith("skip_"):
        tags = table["parser::BcTok"]
        names = [v for i, (v, n, _) in enumerate(tags) if str(i) == n]
        want = ["Newline"] if name == "skip_nls" else ["Newline", "Semi"]
        if len(set(names)) != len(tags) or not set(want) <= set(names):
            raise ValueError(tags)
        return len(tags), f"{json.dumps(want)}.contains ({json.dumps(names)}[x.val]!)"
    want = [9, 10, 13, 32] if name == "jsonSpace" else [ord(c) for c in "!.?"]
    return 256, f"{want}.contains x.val"


def predicate(name, codes, table):
    size, rhs = expected(name, table)
    return f"∀ x : Fin {size}, {codes}.contains x.val = {rhs} := by decide +kernel"


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    base = Path(__file__).with_name("Cursors.mir.in")
    patterns = dict(s.split("\n", 1) for s in base.read_text().strip().split("\n\n"))
    lean = base.with_name("Cursors.lean.in").read_text()
    found = set()
    proofs, hits = ["firstStop", "significant", "cells", "wordEnd"], {}
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in families:
            continue
        table = tables[path.stem]
        ty, pos, fields = layouts[crate]
        text = path.read_text()
        for start, sig, body in bodies(text):
            name = sig[3:].partition("(")[0].split("::")[-1]
            if sig.startswith("fn validate_bounded_json::{closure#0}("):
                name = "jsonSpace"
                if [n for n, _, i, _ in captures(body) if i == "0"] != ["buf"]:
                    raise ValueError(sig)
            if name not in families[crate]:
                continue
            if name in found:
                raise ValueError(sig)
            found.add(name)
            (row,), = table[ty]
            if row.split()[pos+1:pos+1+len(fields)] != fields:
                raise ValueError(ty)
            p = capture(patterns[name], graph(body))
            if p is None:
                raise ValueError(sig)
            if p:
                pred = predicate(name, list(map(int, p.values())), table)
                if name != "scan_word_end":
                    size, rhs = expected(name, table)
                    code = list(map(int, p.values()))
                    rhs = rhs.replace("x.val", "(input i).val")
                    pred = f"""∀ (input : Nat → Fin {size}) (pos stop : Nat), pos ≤ stop →
  boundary (fun i => {rhs}) pos stop (skip (fun i => {code}.contains (input i).val) pos stop) := by
    intro input pos stop h
    have accept : {pred}
    have same := funext (fun i => accept (input i))
    rw [← same]
    exact firstStop _ _ _ h"""
                lean += f"theorem {name} : {pred}\n#print axioms {name}\n"
                proofs.append(name)
            else:
                name = "significant" if name in ("active_limbs", "trim_vec") else "cells"
            hits[path.name, text.count("\n", 0, start)+1, sig] = "cursors", name
    if len(hits) != 8 or len(set(proofs)) != 8:
        raise ValueError(hits)
    dest = out/(arch+"-cursors.lean")
    dest.write_text(lean+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "cursor loop contracts")
    return hits
