"""Check the guard interval and positional byte weights independently of source expressions."""
import re
from values import check_lean


def claim(code, width, order, fixed):
    ops, out, aliases, _ = code
    *loads, (array, args), (convert, src) = ops
    if (aliases or array != "#array" or len(args) != width or src != [f"%{len(loads)}"]
            or out != f"%{len(loads)+1}"):
        raise ValueError(code)
    offsets, guards, bytes_ = {"arg1": "i"}, [], {}
    for j, (name, xs) in enumerate(loads):
        key = f"%{j}"
        if name == "Add" and xs[0] == "arg1" and xs[1].isdecimal() and not fixed:
            offsets[key] = f"((i + {xs[1]}) % 18446744073709551616)"
        elif name == "#index checked" and xs[0] == "arg0":
            pos = xs[1] if fixed and xs[1].isdecimal() else offsets[xs[1]]
            guards.append(pos+" < n")
            bytes_[key] = f"(b {pos}).val"
        else:
            raise ValueError(code)
    m = re.fullmatch(r"core::num::<impl u"+str(width*8)+r">::from_(le|be)_bytes", convert)
    if not m:
        raise ValueError(convert)
    observed = "0"
    for key in args if m[1] == "be" else reversed(args):
        observed = f"({observed} * 256 + {bytes_[key]})"
    start = "0" if fixed else "i"
    def pos(j):
        return str(j) if fixed else f"(i + {j})" if j else "i"
    expected = " + ".join(f"(b {pos(j)}).val * {256**(j if order=='le' else width-1-j)}"
                          for j in range(width))
    tactic = "" if fixed else (
        "by_cases h : i < n\n  · " +
        "\n    ".join(f"have h{j} : (i + {j}) % 18446744073709551616 = i + {j} := Nat.mod_eq_of_lt (by omega)"
                      for j in range(1, width)) +
        "\n    simp only ["+", ".join(f"h{j}" for j in range(1, width))+"]\n    split <;> split <;> first | omega | apply congrArg some; omega | rfl\n  · ")
    return (f"(b : Nat → Fin 256) (n : Nat) "+("" if fixed else "(i : Nat) (hn : n < 9223372036854775808) ")+
            f":\n  (if {' ∧ '.join(guards)} then some {observed} else none) =\n"
            f"  (if {start} + {width} ≤ n then some ({expected}) else none) := by\n  "
            f"{tactic}split <;> split <;> first | omega | apply congrArg some; omega | rfl")


def validate(arch, out, candidates, hits):
    proof = out/(arch+"-reads.lean")
    names = []
    with proof.open("w") as lean, proof.with_suffix(".tsv").open("w") as rows:
        print("import Std\nnamespace Checked", file=lean)
        print("mir", "line", "trace", "word", sep="\t", file=rows)
        for key, (_, trace) in hits.items():
            crate = key[0].split("-")[0]
            if crate not in ("compcol", "rustbox_archive", "rustbox_primitive_core"):
                continue
            m = re.fullmatch(r"fn (rd_(le|be)32|(?:read_)?u(?:16|32|64)_(le|be))"
                             r"\(_1: &\[u8\](, _2: usize)?\) -> u(16|32|64) \{", key[2])
            if not m:
                continue
            name = m[1]
            names.append(name)
            spec = claim(candidates[key][1], int(m[5])//8, m[2] or m[3], not m[4])
            print(f"theorem {name} {spec}\n#print axioms {name}", file=lean)
            print(*key[:2], trace, name, sep="\t", file=rows)
    if len(names) != 10:
        raise ValueError(names)
    check_lean(proof, names)
