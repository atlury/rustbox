"""Bind slice, table and counter callbacks to the checked caller traces."""
import re
from abi import capture, graph
from bindings import captures
from values import bodies, check_lean, declarations

suffix = {
    "links::{closure#2}::{closure#4}": "ip::links::",
    "interfaces::{closure#0}::{closure#0}": "ip::",
    "nft::{closure#5}::{closure#1}::{closure#0}": "ip::",
}
bounds = '"index out of bounds: the length is {} but the index is {}"'
guard = f"assert(copy _4, {bounds}, const N, copy _2)"
rules = {
    "rustbox_primitives": [
        ("join::<impl", "::get::{closure#0}", "joinRange", ["self"],
         """_5 = no_retag copy (_1.0: &join::Row); _3 = &((*_5).0: alloc::vec::Vec<u8>); _4 = <core::ops::Range<usize> as Clone>::clone(move _2) =>
_0 = <alloc::vec::Vec<u8> as Index<core::ops::Range<usize>>>::index(move _3, move _4) =>
return;"""),
        ("delta::", "{closure#0}", "difference", ["now", "before"],
         f"""_4 = Lt(copy _2, const N); {guard} -> [success: bb1, unwind unreachable];
_6 = no_retag copy ((*_1).0: &[u128; N]); _3 = copy (*_6)[_2]; {guard} -> [success: bb2, unwind unreachable];
_7 = no_retag copy ((*_1).1: &[u128; N]); _5 = copy (*_7)[_2]; _0 = core::num::<impl u128>::saturating_sub(move _3, move _5) =>
return;""")],
    "zrip_core": [
        ("huffman::encode::", "::compressed_size_single::{closure#0}", "codeLength", ["self"],
         f"""_3 = copy (*_2); _5 = copy _3 as usize (IntToInt); _6 = Lt(copy _5, const @limit@_usize); assert(move _6, {bounds}, const 256_usize, copy _5) -> [success: bb1, unwind unreachable];
_7 = no_retag copy ((*_1).0: &huffman::encode::HuffmanEncodeTable); _4 = copy ((*_7).0: [u8; 256])[_5]; _0 = move _4 as usize (IntToInt); return;""")],
    "rustbox_readelf": [
        ("file_header::", "{closure#1}::{closure#1}", "pie", [],
         """_3 = copy (_2.0: i64); switchInt(copy _3) -> [@tag@: bb1, otherwise: bb2];
_6 = &_2; _5 = Dyn::d_val(move _6) -> [return: bb3, unwind unreachable];
_0 = const false; goto -> bb4;
_4 = BitAnd(move _5, const @mask@_u64); _0 = Ne(move _4, const 0_u64); goto -> bb4;
return;""")],
}

claims = {
    "joinRange": """∀ (xs : List UInt8) (lo hi : Nat), lo ≤ hi → hi ≤ xs.length →
  xs.extract lo hi = (xs.drop lo).take (hi - lo) ∧ (xs.extract lo hi).length = hi - lo := by
    intros; rw [List.extract_eq_take_drop]; simp; omega""",
    "difference": """∀ (now before : Nat), now < 2^128 → before < 2^128 →
  now - before < 2^128 ∧ (now - before) + before = max now before := by intros; omega""",
    "codeLength": """∀ (i : Fin 256) (width : Fin 256 → Fin 256),
  256 = %(limit)s ∧ i.val %% 2^64 < %(limit)s ∧ (width i).val %% 2^64 = (width i).val := by
    intro i w; have := (w i).isLt; omega""",
    "pie": """∀ (tag flags : BitVec 64),
  (if tag = %(tag)s then (flags &&& %(mask)s) != 0 else false) =
  (decide (tag = 0x6ffffffb) && flags.getLsbD 27) := by
    intro tag flags
    rw [show (%(mask)s : BitVec 64) = BitVec.twoPow 64 27 by decide +kernel, BitVec.and_twoPow]
    change (if tag = 0x6ffffffb then _ else false) = _
    split <;> rename_i h <;> simp only [h, decide_true, decide_false, Bool.false_and, Bool.true_and]
    cases flags.getLsbD 27 <;> decide +kernel""",
}
# strip_suffix on a singleton inspects the final byte and removes only it.
last = """∀ (xs : List UInt8) (ys : List UInt8),
  (if xs.getLast? = some %s then some xs.dropLast else none) = some ys ↔ xs = ys ++ [0] := by
    intro xs ys
    constructor
    · split
      · rename_i h
        obtain ⟨zs, rfl⟩ := List.getLast?_eq_some_iff.mp h
        simp
      · simp
    · rintro rfl; simp"""


def promoted(text, head, body):
    label = head+"::promoted[0]"
    call = "_0 = core::slice::<impl [u8]>::strip_suffix::<[u8; 1]>(move _2, const "+suffix[head]+label+") =>\nreturn;"
    if capture(call, graph(body)) is None:
        raise ValueError(head)
    init, = re.findall(r"^const "+re.escape(label)+r": &\[u8; 1\] = \{\n(.*?)^\}", text, re.S | re.M)
    return capture("_1 = [const @byte@_u8]; _0 = &_1; return;", graph(init))["byte"]


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    for crate, ty, name in (("rustbox_primitives", "join::Row", "data"),
                            ("zrip_core", "huffman::encode::HuffmanEncodeTable", "num_bits"),
                            ("elf", "dynamic::Dyn", "d_tag")):
        rows = {tuple(v[ty][0]) for k, v in tables.items() if k.startswith(crate+"-") and ty in v}
        (fields,), = rows
        if fields.split()[:2] != ["named", name]:
            raise ValueError(ty)
    hits, proofs = {}, {}
    for path in files:
        crate = path.name.split("-")[0]
        if crate not in rules:
            continue
        text = path.read_text()
        for pos, sig, body in bodies(text):
            head = sig[3:].partition("(")[0]
            if crate == "rustbox_primitives" and head in suffix:
                name = head.partition("::")[0]+"Terminator"
                proofs[name] = last % promoted(text, head, body)
            else:
                for prefix, end, name, fields, pattern in rules[crate]:
                    if head.startswith(prefix) and head.endswith(end):
                        p = capture(pattern, graph(body))
                        slots = sorted((int(i), n) for n, _, i, _ in captures(body))
                        if p is None or slots != list(enumerate(fields)):
                            raise ValueError(sig)
                        proofs[name] = claims[name] % p if p else claims[name]
                        break
                else:
                    continue
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "callbacks", name
    if len(hits) != len(proofs) or len(hits) != 7:
        raise ValueError(hits)
    dest = out/(arch+"-callbacks.lean")
    dest.write_text("import Std\nnamespace Checked\n"+"".join(
        f"theorem {n} : {stmt}\n#print axioms {n}\n" for n, stmt in proofs.items())+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "callback contracts")
    return hits
