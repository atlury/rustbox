"""Check the four LZMA state updates against a finite transition table."""
import re
from collections import Counter

from values import check_lean

# Columns are the old state. Rows correspond to the four symbol classes.
transitions = {
    "literal": [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 4, 5],
    "match": [7]*7 + [10]*5,
    "rep": [8]*7 + [11]*5,
    "short_rep": [9]*7 + [11]*5,
}


def path(steps, result, aliases, targets):
    env = {"arg0": "(BitVec.ofNat 64 s.val)", "$lzma::LIT_STATES": "7"}
    guards = []

    def val(x):
        return x if x.isdecimal() else env[x]

    for i in range(len(steps)+1):
        for at, reg, src in aliases:
            if at == i:
                env["@"+reg] = val(src)
        if i == len(steps):
            break
        op, args = steps[i]
        if op in ("#when true", "#when false"):
            x, = args
            guards.append(("¬ " if op.endswith("false") else "") + val(x))
        else:
            x, y = args
            symbol = {"Lt": "<", "Le": "≤", "Sub": "-"}[op]
            env[f"%{i}"] = f"({val(x)} {symbol} {val(y)})"
    return f"(if {' ∧ '.join(guards)} then [({val(result)} : BitVec 64).toNat] else [])"


def validate(arch, files, out, candidates, hits, literals):
    mir, = [f for f in files if f.name.startswith("compcol-")]
    values = literals[mir.name]
    if values.get("$LIT_STATES") != ("$lzma::LIT_STATES", "7") or values.get("$STATES") != ("$lzma::STATES", "12"):
        raise ValueError("unexpected LZMA state space")
    counts, names = Counter(), []
    proof = out / (arch+"-lzma.lean")
    with proof.open("w") as lean, proof.with_suffix(".tsv").open("w") as rows:
        print("mir", "line", "trace", "transition", sep="\t", file=rows)
        print("import Std\nnamespace Checked", file=lean)
        for key, (_, trace) in hits.items():
            m = re.fullmatch(r"fn state_after_(\w+)\(_1: usize\) -> usize \{", key[2])
            if key[0] != mir.name or not m:
                continue
            kind = m[1]
            counts[kind] += 1
            name = f"{kind}_{counts[kind]}"
            names.append(name)
            print(*key[:2], trace, name, sep="\t", file=rows)
            observed = " ++\n    ".join(path(*code) for code in candidates[key][1])
            print(f"theorem {name} : ∀ s : Fin 12,\n"
                  f"  let expected := {transitions[kind]}[s.val]\n"
                  f"  expected < 12 ∧ ({observed}) = [expected] := by decide\n"
                  f"#print axioms {name}", file=lean)
        key, = [k for k in hits if k[0] == mir.name and
                k[2] == "fn reorder_reps(_1: [u32; 4], _2: u32) -> [u32; 4] {"]
        print(*key[:2], hits[key][1], "reorder", sep="\t", file=rows)
        paths = candidates[key][0]
        names.append("reorder")
        claims = []
        for i in range(4):
            test = (f"#case equal {i}" if i < 3 else "#default 0 1 2", ["arg1"])
            ops, result = paths[i]
            if i == 0:
                if (ops, result) != ([test], "arg0"):
                    raise ValueError(key)
                out_list = "xs"
            else:
                order = [int(args[1]) for _, args in ops[1:-1]]
                reads = [("#index", ["arg0", str(n)]) for n in order]
                pack = ("#array", ["%1", "%2", "%3", "%4"])
                if len(order) != 4 or (ops, result) != ([test, *reads, pack], "%5"):
                    raise ValueError(key)
                out_list = "[" + ", ".join(f"xs[{n}]'(by simp [xs])" for n in order) + "]"
            claims.append(f"{out_list} = xs[{i}]'(by simp [xs]) :: xs.eraseIdx {i}")
        print("theorem reorder (a b c d : UInt32) : let xs := [a,b,c,d]; " +
              " ∧ ".join(claims) + " := by exact ⟨rfl, rfl, rfl, rfl⟩\n#print axioms reorder", file=lean)
    if counts != {k: 2 for k in transitions}:
        raise ValueError(("missing LZMA transition", counts))
    check_lean(proof, names)
