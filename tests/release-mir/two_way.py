"""Bind the byte search and both suffix orders to the same release graphs."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean

here = Path(__file__).parent


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("rustbox_sedes-")]
    text = path.read_text()
    names = {"maximal_suffix": "maximalSuffix", "bytes::find": "twoWay"}
    pending = dict(item.split("\n", 1) for item in
                   (here/"TwoWay.mir.in").read_text().strip().split("\n\n"))
    hits = {}
    for pos, sig, body in bodies(text):
        name = sig[3:].split("(")[0]
        if name in names:
            if graph(body) != pending.pop(sig):
                raise ValueError(sig)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "two_way", names[name]
    if pending or len(hits) != len(names):
        raise ValueError("incomplete Two-Way search graphs")
    proof = out/(arch+"-two-way.lean")
    proof.write_text((here.parents[1]/"proofs/TwoWay.lean").read_text() +
                     (here/"TwoWay.lean.in").read_text() +
                     "".join("#print axioms "+n+"\n" for n in names.values())+"end Checked\n")
    check_lean(proof, names.values())
    print(arch,len(hits),"Two-Way search contracts")
    return hits
