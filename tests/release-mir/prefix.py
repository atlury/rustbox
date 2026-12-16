"""Check the four eight-byte prefix loops and the Zstandard tail predicate."""
import re
from abi import capture, graph
from values import bodies, check_lean, here


def validate(arch, files, out):
    hits, params = {}, {}
    patterns = (here/"Prefix.mir.in").read_text().strip().split("\n\n")
    for crate, group in (("compcol-", patterns[:2]), ("zrip_encode-", patterns[2:])):
        path, = [p for p in files if p.name.startswith(crate)]
        text = path.read_text()
        rows = list(bodies(text))
        if crate == "zrip_encode-":
            sig, = [s for _, s, _ in rows if s.startswith("fn count_match::{closure#0}(")]
            callback, = re.findall(r"\{closure@engines/zrip-encode/src/primitives.rs:[\d: ]+\}", sig)
        else:
            callback = ""
        for pattern in group:
            pattern = (pattern.replace("$callback", callback).replace("$slice", "core::slice::<impl [u8]>::")
                       .replace("$words", "core::slice::Iter<'_, [u8; 8]>").replace("$bytes", "core::slice::Iter<'_, u8>")
                       .replace("$u64", "core::num::<impl u64>::")
                       .replace("$bounds", '"index out of bounds: the length is {} but the index is {}"'))
            sig, trace = pattern.split("\n", 1)
            (pos, _, body), = [r for r in rows if r[1] == sig]
            values = capture(trace, graph(body))
            if values is None or params.keys() & values.keys():
                raise ValueError(sig)
            params.update(values)
            if "closure@" not in sig:
                proof = {"common_prefix": "commonSpec", "match_len_from": "fromSpec",
                         "match_extend": "extendSpec", "count_match": "countSpec"}[sig[3:].split("(")[0]]
                hits[path.name, text.count("\n", 0, pos)+1, sig] = "prefix", proof
    source = (here/"Prefix.lean.in").read_text().replace("@least@", (here/"LowBits.lean.in").read_text())
    if len(patterns) != 5 or len(hits) != 4 or set(re.findall(r"@(\w+)@", source)) != params.keys():
        raise ValueError(params)
    for key, value in params.items():
        source = source.replace("@"+key+"@", value)
    proof = out/(arch+"-prefix.lean")
    names = ["wordXor", "prefixBytes", "longest", "bounds", "tailCount", "guard", "windows",
             "commonSpec", "extendSpec", "countSpec", "fromSpec"]
    proof.write_text(source+"".join(f"#print axioms {p}\n" for p in names))
    check_lean(proof, names)
    print(arch, len(hits), "common prefix loops")
    return hits
