"""Bind diffy's two reversal maps and the line switch to one involution proof."""
import re
from pathlib import Path

from values import bodies, check_lean, declarations, instructions


def switch(graph):
    if (len(graph) != 6 or graph[0] != ["_2 = discriminant((*_1));",
            "switchInt(move _2) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];"]
            or graph[1] != ["unreachable;"] or graph[5] != ["return;"]):
        raise ValueError(graph)
    for i, tag in enumerate(("Context", "Delete", "Insert")):
        arm = re.fullmatch(rf"_{3+i} = copy \(\(\(\*_1\) as {tag}\)\.0: &\[u8\]\); "
                           rf"_0 = Line::<'_>::(Context|Delete|Insert)\(copy _{3+i}\); goto -> bb5;",
                           " ".join(graph[4-i]))
        if not arm:
            raise ValueError(tag)
        yield tag, arm[1]


def image(name, items):
    # Require the same closure site on the iterator, generic argument,
    # actual argument and callback signature.
    parent, call = items[name]
    child, body = items[name+"::{closure#0}"]
    element = "core::slice::Iter<'_, Line<'_>>"
    span, = re.findall(r"\{closure@[^}]+\}", parent[2])
    if (parent[2] != f"fn {name}(_1: &[Line<'_>]) -> FilterMap<{element}, {span}> {{"
            or child[2] != f"fn {name}::{{closure#0}}(_1: &mut {span}, _2: &Line<'_>) -> Option<&[u8]> {{"
            or call != [["_2 = core::slice::<impl [Line<'_>]>::iter(move _1) -> [return: bb1, unwind unreachable];"],
                        [f"_0 = <{element} as Iterator>::filter_map::<&[u8], {span}>"
                         f"(move _2, const ZeroSized: {span}) -> [return: bb2, unwind unreachable];"], ["return;"]]):
        raise ValueError(name)
    for skip, tag in enumerate(("Delete", "Insert"), 1):
        arms = "1: bb2, 2: bb3" if skip == 1 else "1: bb3, 2: bb2"
        if body == [["_3 = discriminant((*_2));", f"switchInt(move _3) -> [0: bb4, {arms}, otherwise: bb1];"],
                    ["unreachable;"], ["_0 = const Option::<&[u8]>::None;", "goto -> bb6;"],
                    [f"_4 = copy (((*_2) as {('Insert' if skip == 1 else 'Delete')}).0: &[u8]);", "goto -> bb5;"],
                    ["_4 = copy (((*_2) as Context).0: &[u8]);", "goto -> bb5;"],
                    ["_0 = Option::<&[u8]>::Some(copy _4);", "goto -> bb6;"], ["return;"]]:
            return tag
    raise ValueError(body)


def validate(arch, out, files, candidates, hits):
    mir, = [f for f in files if f.name.startswith("diffy-")]
    text = mir.read_text()
    table = declarations(out/(arch+".types"))[mir.stem]
    keys, images = {}, {}
    for pos, sig, body in bodies(text):
        if m := re.match(r"fn ((?:pre|post)_image(?:::\{closure#0\})?)\(", sig):
            if m[1] in images:
                raise ValueError(sig)
            images[m[1]] = (mir.name, text.count("\n", 0, pos)+1, sig), instructions(body)
        if m := re.search(r"::reverse\(_1: &(Line|Hunk|Patch)<'_>\) -> \1<'_> \{", sig):
            if m[1] in keys:
                raise ValueError(sig)
            keys[m[1]] = mir.name, text.count("\n", 0, pos)+1, sig
            if m[1] == "Line":
                graph = instructions(body)
    names = ["Context", "Delete", "Insert"]
    if table["Line"] != [[v, str(i), "tuple 0"] for i, v in enumerate(names)]:
        raise ValueError(table["Line"])
    for ty, field, child, head, args in [
        ("Hunk", "lines", "Line", "old_range new_range function_context",
         ["arg0.new_range", "arg0.old_range", "arg0.function_context", "%2"]),
        ("Patch", "hunks", "Hunk", "original modified", ["%0", "%1", "%4"]),
    ]:
        key = keys[ty]
        ops = [("clone", ["arg0.modified"]), ("clone", ["arg0.original"])] if ty == "Patch" else []
        n = len(ops)
        fields = head+" "+field
        ops += [("iter", ["arg0."+field]), ("map", [f"%{n}", "$"+child+"::reverse"]),
                ("collect", [f"%{n+1}"]), ("#record "+ty+" "+fields, args)]
        if (key not in hits or candidates[key][0] != (ops, f"%{n+3}")
                or table[ty] != [["named "+fields]]):
            raise ValueError(ty)
    offset, = [k for k in hits if k[0] == mir.name and "::offset(_1: &HunkRange)" in k[2]]
    if table["HunkRange"] != [["named start len"]] or candidates[offset][0] != (
            [("is_empty", ["arg0"]), ("Not", ["%0"]), ("usize::from", ["%1"]),
             ("saturating_sub", ["arg0.start", "%2"])], "%3"):
        raise ValueError(offset)
    source = Path(__file__).with_name("reverse.lean.in").read_text()
    for before, after in switch(graph):
        source = source.replace("@"+before[0]+"@", after)
    additional = {keys["Line"]: "lineSpec"}
    for part in ("pre", "post"):
        source = source.replace("@"+part+"@", image(part+"_image", images))
        additional[images[part+"_image"][0]] = "swapLines"
        additional[images[part+"_image::{closure#0}"][0]] = part+"Line"
    proofs = ["preLine", "postLine", "lineSpec", "swapLines", "reverseHunk", "reversePatch", "offsetSpec", "positionRoundTrip"]
    dest = out/(arch+"-reverse.lean")
    dest.write_text(source+"".join(f"\n#print axioms {p}" for p in proofs)+"\n")
    check_lean(dest, proofs)
    with dest.with_suffix(".tsv").open("w") as index:
        print("mir", "line", "trace", "proof", sep="\t", file=index)
        print(*offset[:2], hits[offset][1], "offsetSpec", sep="\t", file=index)
        for ty, proof in zip(["Line","Hunk","Patch"], ["lineSpec","reverseHunk","reversePatch"]):
            k = keys[ty]
            print(*k[:2], hits[k][1] if k in hits else "", proof, sep="\t", file=index)
        for key, proof in additional.items():
            if proof != "lineSpec":
                print(*key[:2], hits[key][1] if key in hits else "", proof, sep="\t", file=index)
    return additional
