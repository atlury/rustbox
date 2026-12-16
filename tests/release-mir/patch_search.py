"""Connect the patch parser's two searches and line iterator to their Lean models."""
import re
from pathlib import Path

from abi import capture, graph
from values import bodies, check_lean

here = Path(__file__).parent


def translate(text):
    rows = list(bodies(text))
    nxt, = [s[3:].split("(")[0] for _, s, _ in rows if "::next(_1: &mut LineIter<'_>)" in s]
    callbacks = []
    for fn in ("find_byte::{closure#0}", "find_byte::{closure#1}", nxt+"::{closure#0}"):
        sig, = [s for _, s, _ in rows if s.startswith("fn "+fn+"(")]
        span, = re.findall(r"\{closure@engines/diffy/src/lib.rs:[\d: ]+\}", sig)
        callbacks.append(span)
    if len(set(callbacks)) != 3:
        raise ValueError(callbacks)
    patterns = (here/"PatchSearch.mir.in").read_text().strip()
    for i, span in enumerate(callbacks):
        patterns = patterns.replace(f"$cb{i}", span)
    patterns = (patterns.replace("$next", nxt).replace("$slice", "core::slice::<impl [u8]>::")
                .replace("$u64", "core::num::<impl u64>::")
                .replace("$bounds", '"index out of bounds: the length is {} but the index is {}"'))
    proofs = {"find_byte": "byteSpec", "find_bytes": "searchSpec", nxt: "lineSpec"}
    params, hits = {}, {}
    for pattern in patterns.split("\n\n"):
        sig, trace = pattern.split("\n", 1)
        (pos, _, body), = [r for r in rows if r[1] == sig]
        constants = capture(trace, graph(body))
        if constants is None or params.keys() & constants.keys():
            raise ValueError(sig)
        params.update(constants)
        if name := proofs.pop(sig[3:].split("(")[0], None):
            hits[text.count("\n", 0, pos)+1, sig] = name
    if proofs:
        raise ValueError(proofs)
    return hits, params


def validate(arch, files, out):
    mir, = [f for f in files if f.name.startswith("diffy-")]
    hits, params = translate(mir.read_text())
    source = (here/"PatchSearch.lean.in").read_text().replace("@least@", (here/"LowBits.lean.in").read_text())
    if set(re.findall(r"@(\w+)@", source)) != params.keys():
        raise ValueError(params)
    for key, value in params.items():
        source = source.replace("@"+key+"@", value)
    proof = out/(arch+"-patch-search.lean")
    names = ["firstLane", "sentinel", "byteSpec", "firstByte", "seekSpec",
             "searchSpec", "progress", "bounds", "lineSpec"]
    proof.write_text(source+"".join(f"#print axioms {p}\n" for p in names))
    check_lean(proof, names)
    return {(mir.name, *key): ("patch_search", name) for key, name in hits.items()}
