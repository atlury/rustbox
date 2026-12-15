"""Check the mutable edit spans used in diffy's hunk compaction."""
import re

from values import bodies, check_lean, declarations, instructions


# Required space or available lines, then the expected half-open interval.
ranges = {
    "shift_up": ("n ≤ p", "p-n", "p+l-n"),
    "shift_down": ("p+l+n ≤ cap", "p+n", "p+l+n"),
    "grow_up": ("n ≤ p", "p-n", "p+l"),
    "grow_down": ("p+l+n ≤ cap", "p", "p+l+n"),
    "shrink_front": ("n ≤ l", "p+n", "p+l"),
    "shrink_back": ("n ≤ l", "p", "p+l-n"),
}


def update(graph):
    # Delete and Insert share a mutable slot. Equal updates both separately.
    expected = [["_3 = discriminant((*_1));", "switchInt(move _3) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];"],
                ["unreachable;"]]
    for tag in ("Insert", "Delete"):
        expected.append([f"_6 = &mut (((*_1) as {tag}).0: Span<'_>);", "goto -> bb5;"])
    if len(graph) != 7 or graph[:4] != expected or graph[-1] != ["return;"] or graph[5][-1] != "goto -> bb6;":
        raise ValueError(graph)
    both = [s for s in graph[4] if not s.startswith("// DBG: ")]
    writes = graph[5][:-1]
    slots = [s.replace("(*_6)", f"(((*_1) as Equal).{i}: Span<'_>)") for i in (0, 1) for s in writes]
    if both != slots+["goto -> bb6;"]:
        raise ValueError(both)
    result, checks = ["p", "l"], []
    for stmt in writes:
        m = re.fullmatch(r"(\(\(\*_6\)\.([12]): usize\)) = (Add|Sub)\(copy \1, copy _2\);", stmt)
        if not m:
            raise ValueError(stmt)
        i = int(m[2])-1
        if m[3] == "Add":
            checks.append(f"{result[i]} + n < 2^64")
            result[i] = f"({result[i]}+n)"
        else:
            checks.append(f"n ≤ {result[i]}")
            result[i] = f"({result[i]}-n)"
    return *result, checks


def length(graph):
    expected = [["_2 = discriminant(_1);", "switchInt(move _2) -> [0: bb4, 1: bb3, 2: bb2, otherwise: bb1];"],
                ["unreachable;"]]
    for tag in ("Insert", "Delete", "Equal"):
        fields = ["&[u32]", "usize", "usize"]
        expected.append([f"_{r} = copy (((_1 as {tag}).0: Span<'_>).{i}: {fields[i]});"
                         for i, r in enumerate([3, 4, 0])]+["goto -> bb5;"])
    if graph != expected+[["return;"]]:
        raise ValueError(graph)


def validate(arch, files, out):
    mir, = [f for f in files if f.name.startswith("diffy-")]
    text = mir.read_text()
    table = declarations(out/(arch+".types"))[mir.stem]
    if (table["Span"] != [["named s pos len"]] or table["DiffOp"] != [
            ["Equal","0","tuple 0 1"], ["Delete","1","tuple 0"], ["Insert","2","tuple 0"]]):
        raise ValueError("unexpected diffy layouts")
    proof = out/(arch+"-spans.lean")
    hits, names = {}, []
    with proof.open("w") as lean:
        print("import Std\nnamespace Checked", file=lean)
        for pos, sig, body in bodies(text):
            m = re.search(r"::(\w+)\(_1: (?:&mut )?DiffOp<'_>[,)]",sig)
            if not m or m[1] not in (*ranges, "len"):
                continue
            name = m[1]
            graph = instructions(body)
            if name == "len":
                length(graph)
                print("theorem len (p l cap : Nat) (_size : cap < 2^64) (_valid : p+l ≤ cap) :"
                      " l = p+l-p ∧ p+l < 2^64 := by omega", file=lean)
            else:
                guard, lo, hi = ranges[name]
                p, l, checks = update(graph)
                checks += [f"{p} = {lo}", f"{p}+{l} = {hi}", f"{p}+{l} ≤ cap"]
                print(f"theorem {name} (p l n cap : Nat) (_size : cap < 2^64) (_valid : p+l ≤ cap)"
                      f" (_room : {guard}) :\n  {' ∧ '.join(checks)} := by omega", file=lean)
            print("#print axioms", name, file=lean)
            names.append(name)
            hits[mir.name,text.count("\n", 0, pos)+1, sig] = "diff_span", name
    if sorted(names) != sorted([*ranges, "len"]):
        raise ValueError(names)
    check_lean(proof, names)
    return hits
