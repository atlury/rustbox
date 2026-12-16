"""Check the guard interval and positional byte weights independently of source expressions."""
import re
from values import check_lean


def horner(xs, order):
    word = "0"
    for x in xs if order == "be" else reversed(xs):
        word = f"({word} * 256 + {x})"
    return word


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
    observed = horner([bytes_[key] for key in args], m[1])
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


def packet_word(paths):
    guard = [("Add", ["arg1", "2"]), ("len", ["arg0"]), ("Gt", ["%0", "%1"])]
    ok = [("#index", ["arg0", "arg1"]), ("Add", ["arg1", "1"]), ("#index", ["arg0", "%5"]),
          ("#array", ["%4", "%6"]), ("u16::from_be_bytes", ["%7"]), ("Ok", ["%8"])]
    if paths != [(guard+[("#when false", ["%2"])]+ok, "%9"),
                 (guard+[("#when true", ["%2"]), ("Err", ["()"])], "%4")]:
        raise ValueError(paths)
    return """(b : Nat → Fin 256) (n i : Nat) (hi : i ≤ n) (hn : n < 2^63) :
  (if (i+2) % 2^64 > n then none else
    if i < n ∧ (i+1) % 2^64 < n then
      some ((b i).val * 256 + (b ((i+1) % 2^64)).val) else none) =
  (if 2 ≤ n-i then some (256 * (b i).val + (b (i+1)).val) else none) := by
  rw [Nat.mod_eq_of_lt (show i+2 < 2^64 by omega), Nat.mod_eq_of_lt (show i+1 < 2^64 by omega)]
  simp only [Nat.mul_comm (b i).val]
  split <;> split <;> first | rfl | omega | split <;> first | rfl | omega"""


def copied(spec, width, order):
    # A temporary fixed-size array, one slice copy and conversion of that same local.
    buf, start, index = ("%1", "%0", 1) if width == 8 else ("%0", "arg1", 0)
    ops = [("BitAnd", ["arg1", "511"])] if width == 8 else []
    ops.extend([(f"#repeat {width}", ["0"]), ("Add", [start, str(width)]),
                ("#record Range start end", [start, f"%{index+1}"]), ("#index", ["arg0", f"%{index+2}"]),
                ("copy_from_slice", [buf, f"%{index+3}"]), (f"u{8*width}::from_{order}_bytes", [buf])])
    if spec != (ops, f"%{len(ops)-1}"):
        raise ValueError(spec)
    at = "(i &&& 511)" if width == 8 else "i"
    n = "520" if width == 8 else "n"
    stop = f"(({at} + {width}) % 18446744073709551616)"
    word = horner([f"(b ({at} + {k})).val" for k in range(width)], order)
    base = "(i % 512)" if width == 8 else "i"
    want = " + ".join(f"(b ({base} + {k})).val * {256**(width-1-k if width == 8 else k)}"
                      for k in range(width))
    if width == 8:
        return (f"(b : Nat → Fin 256) (i : Nat) :\n"
                f"  {at} ≤ {stop} ∧ {stop} ≤ {n} ∧ {stop} - {at} = 8 ∧ {word} = {want} := by\n"
                "  rw [(masked i).2.2, (masked i).1]\n  omega")
    return (f"(b : Nat → Fin 256) (i n : Nat) (hi : i < 18446744073709551616) (hn : n < 9223372036854775808) :\n"
            f"  (if i ≤ {stop} ∧ {stop} ≤ n then some {word} else none) =\n"
            f"  (if i + 4 ≤ n then some ({want}) else none) := by\n"
            "  simp only [(range4 n i hn hi).1]\n  split\n  · apply congrArg some\n    omega\n  · rfl")


def written(spec, order, fixed):
    i, x = (0, "arg1") if fixed else (1, "arg2")
    ops = [("#record RangeTo end", ["4"])] if fixed else [
        ("Add", ["arg1", "4"]), ("#record Range start end", ["arg1", "%0"])]
    ops += [("#index", ["arg0", f"%{i}"]), (f"to_{order}_bytes", [x]),
            ("copy_from_slice", [f"%{i+1}", f"%{i+2}"])]
    if spec != (ops, "()"):
        raise ValueError(spec)
    # The conversion contract gives the four radix-256 digits. Decode them
    # independently and split the destination into the unchanged flanks.
    digits = [f"(v / {256**j} % 256)" for j in (range(4) if order == "le" else reversed(range(4)))]
    start = "0" if fixed else "i"
    args = "" if fixed else "(i : Nat) (hi : i < 18446744073709551616) "
    stop = "4" if fixed else "((i + 4) % 18446744073709551616)"
    return f"""(xs : List Nat) (v : Nat) (hv : v < 4294967296) {args}
    (hn : xs.length < 9223372036854775808) :
    let data := [{", ".join(digits)}]
    let result := if {start} ≤ {stop} ∧ {stop} ≤ xs.length
        then xs.take {start} ++ data ++ xs.drop {stop} else xs
    {horner(digits, order)} = v ∧
      (if {start} + 4 ≤ xs.length then
        result.length = xs.length ∧ result.take {start} = xs.take {start} ∧
        (result.drop {start}).take 4 = data ∧ result.drop ({start} + 4) = xs.drop ({start} + 4)
       else result = xs) := by
  dsimp only
  constructor
  · omega
  · split
    · rename_i h
      have stop : {stop} = {start} + 4 := by omega
      rw [stop, ite_eq_left (by omega)]
      exact overwrite4 xs _ {start} h rfl
    · rw [ite_eq_right (by omega)]"""


def validate(arch, out, candidates, hits):
    proof = out/(arch+"-reads.lean")
    names = ["masked", "range4", "overwrite4"]
    with proof.open("w") as lean, proof.with_suffix(".tsv").open("w") as rows:
        print("import Std\nnamespace Checked", file=lean)
        print("""theorem masked (i : Nat) :
    i &&& 511 = i % 512 ∧ (i &&& 511) + 8 ≤ 520 ∧
    ((i &&& 511) + 8) % 18446744073709551616 = (i &&& 511) + 8 := by
  have h : i &&& 511 = i % 512 := Nat.and_two_pow_sub_one_eq_mod i 9
  rw [h]
  omega

theorem range4 (n i : Nat) (hn : n < 9223372036854775808) (hi : i < 18446744073709551616) :
    let stop := (i + 4) % 18446744073709551616
    (i ≤ stop ∧ stop ≤ n ↔ i + 4 ≤ n) ∧
    (i ≤ stop → stop - i = 4) := by
  dsimp
  omega
#print axioms masked
#print axioms range4

theorem overwrite4 (xs data : List Nat) (i : Nat) (h : i + 4 ≤ xs.length) (hd : data.length = 4) :
    let ys := xs.take i ++ data ++ xs.drop (i + 4)
    ys.length = xs.length ∧ ys.take i = xs.take i ∧
      (ys.drop i).take 4 = data ∧ ys.drop (i + 4) = xs.drop (i + 4) := by
  have hp : (xs.take i).length = i := by rw [List.length_take, Nat.min_eq_left (by omega)]
  have hq : (xs.take i ++ data).length = i + 4 := by rw [List.length_append, hp, hd]
  dsimp only
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [List.length_append, hq, List.length_drop]
    omega
  · rw [List.append_assoc]
    have eq := @List.take_left _ (xs.take i) (data ++ xs.drop (i + 4))
    rw [hp] at eq
    exact eq
  · rw [List.append_assoc]
    have eq := @List.drop_left _ (xs.take i) (data ++ xs.drop (i + 4))
    rw [hp] at eq
    rw [eq]
    have ht := @List.take_left _ data (xs.drop (i + 4))
    rw [hd] at ht
    exact ht
  · have eq := @List.drop_left _ (xs.take i ++ data) (xs.drop (i + 4))
    rw [hq] at eq
    exact eq
#print axioms overwrite4
""", file=lean)
        print("mir", "line", "trace", "word", sep="\t", file=rows)
        for key, (_, trace) in hits.items():
            crate = key[0].split("-")[0]
            m = re.fullmatch(r"fn (?:byte_io::)?(rd_(le|be)32|(?:read_)?u(?:16|32|64)_(le|be))"
                             r"\(_1: &\[u8\](, _2: usize)?\) -> u(16|32|64) \{", key[2])
            if crate == "rustbox_primitives" and key[2] == "fn process_more::efi::word(_1: &[u8]) -> u16 {":
                name, spec = "efiWord", claim(candidates[key][1], 2, "le", True)
            elif crate == "rustbox_primitive_core" and key[2].startswith("fn dns::read_u16_be("):
                name, spec = "packetWord", packet_word(candidates[key][0])
            elif m and crate in ("compcol", "rustbox_archive", "rustbox_primitive_core", "rustbox_core"):
                name = m[1]
                spec = claim(candidates[key][1], int(m[5])//8, m[2] or m[3], not m[4])
            elif crate == "compcol" and (writer := re.fullmatch(
                    r"fn (wr_(le|be)32)\(_1: &mut \[u8\], _2: u32\) -> \(\) \{", key[2])):
                name, spec = writer[1], written(candidates[key][0], writer[2], True)
            elif crate == "rustbox_core" and key[2] == "fn put32(_1: &mut [u8], _2: usize, _3: u32) -> () {":
                name, spec = "put32", written(candidates[key][0], "le", False)
            elif crate == "compcol" and key[2] == "fn word(_1: &[u8; 520], _2: usize) -> u64 {":
                name, spec = "word", copied(candidates[key][0], 8, "be")
            elif crate == "compcol" and key[2] == "fn read_u32(_1: &[u8], _2: usize) -> u32 {":
                name, spec = "read_u32", copied(candidates[key][0], 4, "le")
            else:
                continue
            names.append(name)
            print(f"theorem {name} {spec}\n#print axioms {name}", file=lean)
            print(*key[:2], trace, name, sep="\t", file=rows)
    if len(names) != 21 or not {"read_u16_be", "packetWord", "efiWord"} <= set(names):
        raise ValueError(names)
    check_lean(proof, names)
