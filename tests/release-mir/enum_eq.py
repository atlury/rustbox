"""Check derived PartialEq on enums with payloads, including short-circuit exits."""
import re

from values import bodies, check_lean, declarations, derived, instructions, lookup

guard = ["_3 = discriminant((*_1));", "_4 = discriminant((*_2));", "_5 = Eq(copy _3, copy _4);",
         "switchInt(move _5) -> [0: bb2, otherwise: bb1];"]


def translate(graph, decl):
    seen = {0}

    def tail(i):
        """Follow shared tails of short-circuit branches."""
        path = set()
        while i not in path:
            path.add(i)
            seen.add(i)
            block = graph[i]
            if len(block) != 1 or not (jump := re.fullmatch(r"goto -> bb(\d+);", block[0])):
                return block
            i = int(jump[1])
        raise ValueError("cyclic equality tail")

    def finish(i):
        if tail(i) != ["return;"]:
            raise ValueError(("unexpected equality tail", i))

    def constant(i):
        result, goto = tail(i)
        finish(int(re.fullmatch(r"goto -> bb(\d+);", goto)[1]))
        return re.fullmatch(r"_0 = const (true|false);", result)[1]

    def trace(tag, name):
        # The entry guard establishes equal tags. Evaluate redundant rustc
        # checks for this variant, then track the two borrows for each field.
        known = {"_3": tag, "_4": tag}
        fields, order, path = {}, [], set()
        i = 1
        while i not in path:
            path.add(i)
            seen.add(i)
            for j, op in enumerate(graph[i]):
                if op.startswith("switchInt") or " -> [" in op:
                    if j != len(graph[i])-1:
                        raise ValueError("instructions after terminator")
                if m := re.fullmatch(r"(_\d+) = discriminant\(\(\*_[12]\)\);", op):
                    known[m[1]] = tag
                elif m := re.fullmatch(r"(_\d+) = Ne\(copy _3, copy _4\);", op):
                    known[m[1]] = 0
                elif m := re.fullmatch(r"(_\d+) = Eq\(copy (_\d+), const (\d+)_isize\);", op):
                    known[m[1]] = int(known[m[2]] == int(m[3]))
                elif m := re.fullmatch(r"assume\(move (_\d+)\);", op):
                    if known[m[1]] != 1:
                        raise ValueError("unjustified discriminant assumption")
                elif m := re.fullmatch(r"switchInt\((?:move|copy) (_\d+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];", op):
                    arms = dict(re.findall(r"(\d+): bb(\d+)", m[2]))
                    i = int(arms.get(str(known[m[1]]), m[3]))
                elif m := re.fullmatch(r"(_\d+) = &\(\(\(\*_([12])\) as (\w+)\)\.(\d+): (.+)\);", op):
                    if m[3] != name:
                        raise ValueError(("wrong enum projection", name, op))
                    fields[m[1]] = (m[2], int(m[4]), m[5], 1)
                elif m := re.fullmatch(r"(_\d+) = &(_\d+);", op):
                    side, index, ty, depth = fields[m[2]]
                    fields[m[1]] = (side, index, ty, depth+1)
                elif m := re.fullmatch(r"(_\d+) = <&.+ as (?:core::cmp::)?PartialEq>::eq\(move (_\d+), move (_\d+)\) -> \[return: bb(\d+), unwind unreachable\];", op):
                    lhs, rhs = fields[m[2]], fields[m[3]]
                    if lhs[0] != "1" or lhs[3] != 2 or rhs != ("2", *lhs[1:]):
                        raise ValueError(("unpaired operands", lhs, rhs))
                    order.append(lhs[1])
                    i = int(m[4])
                    if m[1] == "_0":
                        finish(i)
                        return order
                    seen.add(i)
                    step, = graph[i]
                    branch = re.fullmatch(r"switchInt\(move (_\d+)\) -> \[0: bb(\d+), otherwise: bb(\d+)\];", step)
                    if not branch or branch[1] != m[1]:
                        raise ValueError(("missing short circuit", step))
                    miss, i = map(int, branch.groups()[1:])
                    if constant(miss) != "false":
                        raise ValueError("field mismatch accepted")
                elif op == "_0 = const true;" and constant(i) == "true":
                    return order
                else:
                    raise ValueError(("unknown enum equality step", op))
        raise ValueError("cyclic equality")

    miss = constant(2)
    rows = [(int(tag), trace(int(tag), name)) for name, tag, _ in decl]
    if any(k not in seen and b != ["unreachable;"] for k,b in enumerate(graph)):
        raise ValueError("unvisited equality block")
    return miss, rows


def candidates(files, table):
    for file in files:
        text = file.read_text()
        for pos, sig, body in bodies(text):
            if "::eq(" not in sig or "discriminant((*_1))" not in body:
                continue
            info = derived(sig)
            if not info:
                continue
            g = instructions(body)
            if not g or g[0] != guard:
                continue
            module, ty, _ = info
            decl = lookup(table[file.stem], ty, module)
            if not decl or any(len(row) != 3 or not row[1] for row in decl):
                raise ValueError(("missing enum declaration", sig))
            yield (file.name, text.count("\n",0,pos)+1, sig), g, decl


prelude = """import Std
namespace Checked
-- Each variant has its declaration's field count and the MIR comparison order.
abbrev Arms := List (Nat × Nat × List Nat)
def compareAt (pick : Nat → List Nat → List Nat) (arms : Arms)
    (miss : Bool) (a b : Nat) (equal : Nat → Bool) : Option Bool :=
  if a != b then some miss else
    (arms.lookup a).map fun (n, order) => (pick n order).all equal

def actual := compareAt (fun _ order => order)
def required (arms : Arms) := compareAt (fun n _ => List.range n) arms false

theorem correct (arms : Arms) (miss : Bool) (guard : miss = false)
    (valid : arms.all (fun (_,n,xs) => decide (xs.Perm (List.range n))) = true) :
    actual arms miss = required arms := by
  subst miss
  funext a b eq
  unfold actual required compareAt
  induction arms with
  | nil => rfl
  | cons p ps ih =>
    rcases p with ⟨tag,n,xs⟩
    simp only [List.all_cons, Bool.and_eq_true, decide_eq_true_eq] at valid
    by_cases e : a = tag
    · simp [e, valid.1.all_eq (f := eq)]
    · simpa [List.lookup, beq_eq_false_iff_ne.mpr e] using ih valid.2
"""


def validate(arch, files, out):
    source = prelude
    hits = {}
    table = declarations(out / (arch+".types"))
    for key, graph, decl in candidates(files, table):
        miss, rows = translate(graph, decl)
        arms = [(tag, len(fields.split())-1, xs) for (tag,xs), (_,_,fields) in zip(rows, decl)]
        name = f"enumEq_{len(hits)}"
        source += (f"def {name}_arms : Arms := {arms}\n"
                   f"theorem {name} : actual {name}_arms {miss} = required {name}_arms := "
                   "correct _ _ rfl (by decide +kernel)\n")
        if not hits:
            # Change the real mismatched-tag exit and translate again.
            changed = [*graph[:2], ["_0 = const true;", *graph[2][1:]], *graph[3:]]
            bad, _ = translate(changed, decl)
            source += (f"theorem acceptsMismatch : actual {name}_arms {bad} 0 1 (fun _ => true) ≠ "
                       f"required {name}_arms 0 1 (fun _ => true) := by decide +kernel\n")
        hits[key] = "enum_eq", name
    if len(hits) < 39:
        raise ValueError("lost payload equality coverage")
    proofs = [name for _, name in hits.values()] + ["acceptsMismatch"]
    dest = out / f"{arch}-enum-eq.lean"
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "enum equality checks and a mismatch witness")
    return hits
