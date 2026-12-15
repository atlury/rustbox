"""Derived Ord on single-field wrappers and ordered enum discriminants."""
import re

from values import bodies, check_lean, declarations, derived, instructions, lookup

lean = """import Std
namespace Checked
-- Separate the two references received by a single-field comparator.
def invoke {α : Type} (cmp : α → α → Ordering) (x y : α) (l r : Bool) :=
  cmp (if l then y else x) (if r then y else x)

theorem field {α : Type} (cmp : α → α → Ordering) (x y : α) :
    invoke cmp x y false true = cmp x y := by rfl

-- A tied payload comparison can return any Ordering. Unit variants give .eq.
def actual (a b : Int) (tied : Ordering) :=
  match compare a b with
  | .eq => tied
  | r => r

theorem ordered (a b : Int) (tied : Ordering) :
    actual a b tied = if a < b then .lt else if a = b then tied else .gt := by
  unfold actual
  by_cases h : a < b
  · rw [Int.compare_eq_lt.mpr h, ite_eq_left h]
  · rw [ite_eq_right h]
    by_cases e : a = b
    · simp [e]
    · rw [ite_eq_right e, Int.compare_eq_gt.mpr (by omega)]

theorem wrong_side : actual 1 0 .eq ≠ actual 0 1 .eq := by decide
end Checked
"""


def verify(g, decl):
    seen = {0}

    def require(ok):
        if not ok:
            raise ValueError("unexpected Ord operation")

    def compare(block, left, right, end):
        lhs, rhs, call = block
        a = re.fullmatch(r"(_\d+) = &" + re.escape(left) + r"(.+)\);", lhs)
        b = re.fullmatch(r"(_\d+) = &" + re.escape(right) + r"(.+)\);", rhs)
        require(a and b and a[1] != b[1] and a[2] == b[2])
        require(re.fullmatch(r"_0 = <.+ as Ord>::cmp\(move "+a[1]+", move "+b[1]+
                             rf"\) -> \[return: bb{end}, unwind unreachable\];", call))

    require(decl)
    if len(decl) == 1 and len(decl[0]) == 1:
        require(len(decl[0][0].split()) == 2 and g[1:] == [["return;"]])
        compare(g[0], "((*_1).0: ", "((*_2).0: ", 1)
        return "field"
    require(g[0][:-1] == ["_3 = discriminant((*_1));", "_4 = discriminant((*_2));",
                          "_5 = &_3;", "_6 = &_4;"])
    require(re.fullmatch(r"_0 = <(?:isize|u8|u16) as Ord>::cmp\(move _5, move _6\) -> "
                         r"\[return: bb1, unwind unreachable\];", g[0][-1]))
    if all(row[2] == "unit" for row in decl):
        require(g[1:] == [["return;"]])
        return "ordered"

    # Only ties dispatch on the variant. Both operands now have the same tag.
    require(g[1] == ["_7 = discriminant(_0);", "switchInt(move _7) -> [0: bb3, otherwise: bb2];"])
    (jump,) = g[2]
    end = int(re.fullmatch(r"goto -> bb(\d+);", jump)[1])
    require(g[end] == ["return;"])
    seen.update((1, 2, end))
    for name, tag, fields in decl:
        i, path = 3, set()
        while True:
            require(i not in path)
            path.add(i)
            seen.add(i)
            ops = g[i]
            if m := re.fullmatch(r"switchInt\((?:move|copy) (_\d+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];",ops[-1]):
                reg = m[1]
                require((ops[:-1] == [] and reg == "_3") or any(
                    ops[:-1] == [f"{reg} = discriminant((*_{k}));"] for k in (1,2)))
                i = int(dict(re.findall(r"(\d+): bb(\d+)",m[2])).get(tag,m[3]))
                continue
            if fields == "unit":
                require(ops == ["_0 = const Equal;",jump])
            else:
                require(fields == "tuple 0")
                if len(ops) == 5:
                    reg = ops[0].split()[0]
                    require(ops[:2] == [f"{reg} = Eq(copy _4, const {tag}_isize);", f"assume(move {reg});"])
                else:
                    require(len(ops) == 3)
                dest = int(re.search(r"return: bb(\d+)", ops[-1])[1])
                compare(ops[-3:], f"(((*_1) as {name}).0: ", f"(((*_2) as {name}).0: ", dest)
                require(g[dest] == [jump])
                seen.add(dest)
            break
    require(all(i in seen or b == ["unreachable;"] for i,b in enumerate(g)))
    return "ordered"


def validate(arch, files, out):
    table = declarations(out/(arch+".types"))
    hits = {}
    for f in files:
        text = f.read_text()
        for pos, sig, body in bodies(text):
            if "::cmp(" not in sig or not (info := derived(sig)):
                continue
            module, ty, _ = info
            decl = lookup(table[f.stem], ty, module)
            proof = verify(instructions(body), decl)
            hits[f.name, text.count("\n",0,pos)+1, sig] = "ord", proof
    if len(hits) < 17:
        raise ValueError("missing Ord bodies")
    dest = out/(arch+"-ord.lean")
    proofs = ["field", "ordered", "wrong_side"]
    dest.write_text(lean+"".join(f"#print axioms Checked.{n}\n" for n in proofs))
    check_lean(dest, proofs)
    return hits
