"""Check precedence of repeated options through find, map and both callbacks."""
import re

from fragments import straight
from values import bodies, check_lean, instructions

lean = """import Std
namespace Checked
variable {α : Type} (xs : List (UInt8 × α)) (k : UInt8)

def select (last : Bool) :=
  ((if last then xs.reverse else xs).find? (·.1 == k)).map Prod.snd

def values := (xs.filter (·.1 == k)).map Prod.snd

theorem first : select xs k false = (values xs k).head? := by
  unfold select values
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    cases h : x.1 == k <;> simp [h] at ih ⊢

theorem last : select xs k true = (values xs k).getLast? := by
  change select xs.reverse k false = _
  rw [first]
  simp [values, List.filter_reverse, List.head?_reverse]

theorem wrong_order : select [(1,3), (2,0), (1,4)] 1 false ≠
    (values [(1,3), (2,0), (1,4)] 1).getLast? := by decide
end Checked
"""


def option(body, children):
    key, = re.findall(r"^    debug (\w+) => _2;$", body, re.M)
    pair = "(u8, &[u8])"
    field = f"((*_1).0: &alloc::vec::Vec<{pair}>)"
    if not re.fullmatch(r"    debug \w+__values => " + re.escape(f"(*{field});"), body.splitlines()[1]):
        raise ValueError("wrong options capture")
    (pred, g), (project, h) = children
    # rustc emits an extra debug borrow for destructuring the pair.
    n = 4 if len(g) == 1 and len(g[0]) == 7 else 3
    if g != [[f"_{n+2} = no_retag copy (*_2);",
              *(["// DBG: _3 = &((*_6).0: u8);"] if n == 4 else []),
              f"_{n} = copy ((*_{n+2}).0: u8);", f"_{n+3} = no_retag copy ((*_1).0: &u8);",
              f"_{n+1} = copy (*_{n+3});", f"_0 = Eq(move _{n}, move _{n+1});", "return;"]]:
        raise ValueError("changed key test")
    result = ["_0 = copy ((*_2).1: &[u8]);", "return;"]
    if h not in ([result], [["// DBG: _3 = &((*_2).1: &[u8]);", *result]]):
        raise ValueError("changed projection")
    graph = instructions(body)
    desc = len(graph) == 6
    n = int(desc)
    it = f"core::slice::Iter<'_, {pair}>"
    ops = (f"_{9+n} = no_retag copy {field}; "
           f"_{6+n} = <alloc::vec::Vec<{pair}> as Deref>::deref(move _{9+n}); "
           f"_{5+n} = core::slice::<impl [{pair}]>::iter(move _{6+n}); ")
    if desc:
        ops += f"_5 = <{it} as Iterator>::rev(move _6); "
        it = f"Rev<{it}>"
    ops += (f"_4 = &mut _5; _{8+n} = &_2; _{7+n} = {pred} {{ {key}: copy _{8+n} }}; "
            f"_3 = <{it} as Iterator>::find::<{pred}>(move _4, move _{7+n}); "
            f"_0 = core::option::Option::<&{pair}>::map::<&[u8], {project}>(move _3, const ZeroSized: {project});")
    if not graph or straight(graph) != ops:
        raise ValueError("changed option lookup")
    return "last" if desc else "first"


def validate(arch, files, out):
    hits = {}
    for f in files:
        if not f.name.startswith("rustbox_primitives-"):
            continue
        text = f.read_text()
        rows = {s.split("(")[0]: (i, s, b) for i, s, b in bodies(text) if "::{closure#" in s}
        for name, (pos, sig, body) in rows.items():
            if not sig.endswith("}, _2: u8) -> core::option::Option<&[u8]> {") or "__values" not in body:
                continue
            children = []
            for i in range(2):
                _, header, b = rows[name+f"::{{closure#{i}}}"]
                children.append((re.search(r"\{closure@[^}]+\}", header)[0], instructions(b)))
            rule = option(body, children)
            if rule != ("first" if name == "fn capsh::{closure#0}" else "last"):
                raise ValueError(("changed duplicate policy", sig))
            hits[f.name, text.count("\n",0,pos)+1, sig] = "option_value", rule
    if len(hits) < 19 or ("option_value", "first") not in hits.values():
        raise ValueError("lost option coverage")
    path = out / (arch+"-option-values.lean")
    proofs = ["first", "last", "wrong_order"]
    path.write_text(lean + "".join(f"#print axioms Checked.{n}\n" for n in proofs))
    check_lean(path, proofs)
    print(arch, len(hits), "option lookups and a reversed precedence witness")
    return hits
