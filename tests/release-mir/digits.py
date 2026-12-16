"""Compare each emitted decoder with the index in the independent alphabet."""
from string import ascii_uppercase as upper, ascii_lowercase as lower, digits
from byte_rules import translate
from values import bodies, instructions, check_lean

alphabets = {
    "hex": digits+"ABCDEF",
    "quintet": upper+"234567",
    "sextet": upper+lower+digits+"+/",
}
rules = {
    "rustbox_fetch": {"hex_val": "hex"},
    "rustbox_primitives": {"hex_val": "hex"},
    "rustbox_primitive_core": {"hex_val": "hex", "decode_hex_nibble": "hex",
                               "decode_quintet_std": "quintet", "decode_sextet": "sextet"},
    "compcol": {"nb_attempts_for_level": "attempts", "lzma2_dict_size": "dict"},
}


def expected(kind, x):
    if kind == "dict":
        if x >= 40:
            return 2**32 if x == 40 else 0
        base = 4096 << (x // 2)
        return base + (base // 2 if x % 2 else 0) + 1
    if kind == "attempts":
        return 2**min(12, max(3, x))
    b = bytes([x])
    return alphabets[kind].encode().find(b.upper() if kind == "hex" else b)+1


def validate(arch, files, out):
    todo = {(crate, name): kind for crate, names in rules.items() for name, kind in names.items()}
    hits, proofs = {}, {}
    for f in files:
        crate = f.name.split("-")[0]
        if crate not in rules:
            continue
        text = f.read_text()
        for pos, sig, body in bodies(text):
            name = sig[3:].partition("(")[0]
            if name not in rules[crate]:
                continue
            kind = todo.pop((crate, name))
            result = {"attempts": "u32", "dict": "Result<u32, error::Error>"}.get(kind, "Option<u32>" if crate == "rustbox_primitives" else "Option<u8>")
            if sig.replace("core::option::", "") != f"fn {name}(_1: u8) -> {result} {{":
                raise ValueError(sig)
            term = translate(instructions(body), "_1", text, numeric=kind)
            proof = proofs.setdefault((kind, term), "decode"+str(len(proofs)))
            hits[f.name, text.count("\n", 0, pos)+1, sig] = "digit", proof
    if todo:
        raise ValueError(todo)
    dest = out/(arch+"-digits.lean")
    with dest.open("w") as stream:
        print("""import Std
namespace Checked
set_option maxRecDepth 4096
set_option maxHeartbeats 2000000
private theorem exhaustive (f : Nat → Nat) (table : List Nat)
    (h : (List.range 256).map f = table) (x : Nat) (hx : x < 256) :
    table[x]? = some (f x) := by
  rw [← h, List.getElem?_map, List.getElem?_eq_getElem (by simpa)]
  simp""", file=stream)
        for (kind, term), name in proofs.items():
            oracle = [expected(kind, x) for x in range(256)]
            print(f"theorem {name} (x : Nat) (hx : x < 256) : ({oracle} : List Nat)[x]? = some {term} :=\n"
                  f"  exhaustive (fun x => {term}) _ (by decide +kernel) x hx\n#print axioms {name}", file=stream)
    check_lean(dest, proofs.values())
    print(arch, len(hits), "exhaustive byte value checks")
    return hits
