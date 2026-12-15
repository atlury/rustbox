"""Bind ELF byte readers to release MIR and actual enum declarations.
Assume validated MIR, 64-bit usize, standard checked_add/get, Try, exact
array conversion and from_{le,be}_bytes semantics. The signed default
also uses the recognized AnyEndian implementation of the unsigned read.
"""
import re
from fs_ops import call
from sys_calls import check
from values import bodies, check_lean, declarations, here, instructions

ret = ["return;"]
args = ", _2: &mut usize, _3: &[u8]) -> Result<"
flow = "core::result::Result<core::convert::Infallible, parse::ParseError>"
params = "(o : Order) (data : Bytes) (p : Nat)"


def residual(ty, reg, src, bb):
    return [f"_{reg} = move ((_{src} as Break).0: {flow});",
            call(f"_0 = <Result<{ty}, ParseError> as FromResidual<Result<Infallible, ParseError>>>::from_residual(move _{reg})", bb)]


def unsigned(bits, body):
    """Recognize a premature offset store as well, for the failure control."""
    g = instructions(body)
    step, = re.findall(r"const (\d+)_usize", g[0][1])
    byte, ty, n = bits == 8, f"u{bits}", bits // 8
    r = 13 if byte else 14
    expected = [
        ["_7 = copy (*_2);", call(f"_6 = core::num::<impl usize>::checked_add(move _7, const {step}_usize)", 1)],
        ["_8 = ParseError::IntegerOverflow;", call("_5 = Option::<usize>::ok_or::<ParseError>(move _6, move _8)", 2)],
        [call("_4 = <Result<usize, ParseError> as Try>::branch(move _5)", 3)],
        ["_9 = discriminant(_4);", "switchInt(move _9) -> [0: bb5, 1: bb6, otherwise: bb4];"], ["unreachable;"],
        ["_11 = copy ((_4 as Continue).0: usize);", f"_{r+3} = copy (*_2);",
         f"_{r+2} = core::ops::Range::<usize> {{ start: move _{r+3}, end: copy _11 }};",
         call(f"_{r+1} = <&[u8] as ReadBytesExt<'_>>::get_bytes(move _3, move _{r+2})", 8)],
        residual(ty, 10, 4, 7), ["goto -> bb14;" if byte else "goto -> bb21;"],
        [call(f"_{r} = <Result<&[u8], ParseError> as Try>::branch(move _{r+1})", 9)],
        [f"_{r+4} = discriminant(_{r});", f"switchInt(move _{r+4}) -> [0: bb10, 1: bb11, otherwise: bb4];"]]
    early = len(g[5]) == len(expected[5]) + 1
    if early:
        expected[5].insert(2, "(*_2) = copy _11;")
    lsb, msb = "le", "be"
    if byte:
        expected += [
            ["_19 = copy ((_13 as Continue).0: &[u8]);", "_20 = PtrMetadata(copy _19);", "_21 = Lt(const 0_usize, copy _20);",
             'assert(move _21, "index out of bounds: the length is {} but the index is {}", move _20, const 0_usize) -> [success: bb13, unwind unreachable];'],
            residual(ty, 18, 13, 12), ["goto -> bb14;"],
            ["_12 = copy (*_19)[0 of 1];", "(*_2) = copy _11;", "_0 = Result::<u8, ParseError>::Ok(copy _12);", "goto -> bb15;"],
            ["goto -> bb15;"], ret]
        check(step == "1", "byte index requires a one-byte slice")
    else:
        msb, lsb = (re.search(r"from_(le|be)_bytes", g[i][0])[1] for i in [17, 18])
        expected += [
            ["_20 = copy ((_14 as Continue).0: &[u8]);", call(f"_13 = <&[u8] as TryInto<[u8; {n}]>>::try_into(move _20)", 13)],
            residual(ty, 19, 14, 12), ["goto -> bb20;"],
            [call(f"_12 = <Result<[u8; {n}], TryFromSliceError> as Try>::branch(move _13)", 14)],
            ["_21 = discriminant(_12);", "switchInt(move _21) -> [0: bb15, 1: bb16, otherwise: bb4];"],
            [f"_22 = copy ((_12 as Continue).0: [u8; {n}]);", "(*_2) = copy _11;", "_24 = discriminant(_1);",
             "switchInt(move _24) -> [0: bb18, 1: bb17, otherwise: bb4];"],
            [call(f"_0 = <Result<{ty}, ParseError> as FromResidual<Result<Infallible, TryFromSliceError>>>::"
                  "from_residual(const Result::<Infallible, TryFromSliceError>::Err(TryFromSliceError(())))", 20)],
            [call(f"_23 = core::num::<impl {ty}>::from_{msb}_bytes(move _22)", 19)],
            [call(f"_23 = core::num::<impl {ty}>::from_{lsb}_bytes(move _22)", 19)],
            [f"_0 = Result::<{ty}, ParseError>::Ok(move _23);", "goto -> bb22;"], ["goto -> bb21;"], ["goto -> bb22;"], ret]
    check(g == expected, ty)
    orders = {"le": ".little", "be": ".big"}
    return f"fetch {str(early).lower()} {n} {step} {orders[lsb]} {orders[msb]}"


def readers(take, proofs):
    for bits in (8, 16, 32, 64):
        default = bits == 8
        stem = "EndianParse::" if default else "endian::"
        recv = "Self" if default else "AnyEndian"
        n = bits // 8
        name = f"parse_u{bits}_at"
        body = take(f"{stem}{name}(_1: {recv}{args}u{bits}, ParseError>", name)
        fn = unsigned(bits, body)
        proofs[name] = f"{params} : {fn} o data p = spec {n} o data p := cursor {n} o data p"
        proofs[name+"_post"] = (
            f"{params} : let r := {fn} o data p; within {bits} r ∧ "
            "(∀ e, r.2 = .inl e → r.1 = p ∧ e ≠ .conversion) ∧ "
            f"(∀ x, r.2 = .inr x → r.1 = p + {n} ∧ r.1 ≤ data.length ∧ r.1 < 2^64) := post {n} o data p")
        if bits == 16:
            bad = unsigned(bits, body.replace("_17 = copy (*_2);", "_17 = copy (*_2);\n        (*_2) = copy _11;"))
            proofs["early_store"] = f": {bad} .little [0, 1] 1 ≠ spec 2 .little [0, 1] 1 := by decide"
            bad = unsigned(bits, body.replace("from_be_bytes", "from_le_bytes"))
            proofs["wrong_order"] = f": {bad} .big [1, 2] 0 ≠ spec 2 .big [1, 2] 0 := by decide"
            bad = unsigned(bits, body.replace("const 2_usize", "const 1_usize"))
            proofs["short_step"] = f": {bad} .little [1] 0 ≠ spec 2 .little [1] 0 := by decide"
        if bits < 32:
            continue
        name = f"parse_i{bits}_at"
        g = instructions(take(f"EndianParse::{name}(_1: Self{args}i{bits}, ParseError>", name))
        check(g == [
            [call(f"_6 = <Self as EndianParse>::parse_u{bits}_at(move _1, move _2, move _3)", 1)],
            [call(f"_5 = <Result<u{bits}, ParseError> as Try>::branch(move _6)", 2)],
            ["_7 = discriminant(_5);", "switchInt(move _7) -> [0: bb4, 1: bb5, otherwise: bb3];"], ["unreachable;"],
            [f"_9 = copy ((_5 as Continue).0: u{bits});", f"_4 = copy _9 as i{bits} (IntToInt);",
             f"_0 = Result::<i{bits}, ParseError>::Ok(move _4);", "goto -> bb7;"],
            residual(f"i{bits}", 8, 5, 6), ["goto -> bb7;"], ret], name)
        proofs[name+"_generic"] = (f"{{E : Type}} (r : Nat × (E ⊕ Nat)) (h : within {bits} r) : signed {bits} r = "
                                  f"Prod.map id (Sum.map id (twos {bits})) r := reinterpret _ _ h")
        proofs[name] = (f"{params} : signed {bits} ({fn} o data p) = "
                        f"Prod.map id (Sum.map id (twos {bits})) (spec {n} o data p) := cast_signed {n} o data p")


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("elf-")]
    decl = declarations(out / (arch + ".types"))[path.stem]
    check(decl["endian::AnyEndian"] == [["Little", "0", "unit"], ["Big", "1", "unit"]], "AnyEndian tags")
    text, hits, proofs = path.read_text(), {}, {}
    defs = [(i, s, b, re.sub(r"<impl at engines/elf/src/(?:endian|parse)\.rs:[\d: ]+>::", "", s))
            for i, s, b in bodies(text)]

    def take(sig, name):
        (i, s, b), = [(i, s, b) for i, s, b, short in defs if short == f"fn {sig} {{"]
        hits[path.name, text.count("\n", 0, i)+1, s] = "elf_words", name
        return b

    readers(take, proofs)
    g = instructions(take("parse::get_bytes(_1: &[u8], _2: core::ops::Range<usize>) -> Result<&[u8], ParseError>", "get_bytes"))
    check(g == [
        ["_3 = copy (_2.0: usize);", "_4 = copy (_2.1: usize);",
         call("_5 = slice::<impl [u8]>::get::<core::ops::Range<usize>>(move _1, move _2)", 1)],
        ["_7 = (copy _3, copy _4);", "_6 = ParseError::SliceReadError(move _7);",
         call("_0 = Option::<&[u8]>::ok_or::<ParseError>(move _5, move _6)", 2)], ret], "get_bytes")
    proofs["get_bytes"] = "(d : Bytes) (a b : Nat) : get d a b = rangeSpec d a b := range_ok d a b"
    g = instructions(take("endian::is_little(_1: AnyEndian) -> bool", "is_little"))
    tag, = re.findall(r"const (\d+)_isize", g[0][1])
    check(g == [["_2 = discriminant(_1);", f"_0 = Eq(copy _2, const {tag}_isize);", "return;"]], "is_little")
    little = f"((if o == .little then 0 else 1 : Nat) == {tag})"
    proofs["is_little"] = f"(o : Order) : {little} = decide (o = .little) := by cases o <;> rfl"
    check(instructions(take("EndianParse::is_big(_1: Self) -> bool", "is_big")) ==
          [[call("_2 = <Self as EndianParse>::is_little(move _1)", 1)], ["_0 = Not(move _2);", "return;"]], "is_big")
    proofs["is_big_generic"] = "(little : Bool) : (!little) = decide (little = false) := by cases little <;> rfl"
    proofs["is_big"] = f"(o : Order) : (!{little}) = decide (o = .big) := by cases o <;> rfl"
    g = instructions(take("endian::from_ei_data(_1: u8) -> Result<AnyEndian, ParseError>", "from_ei_data"))
    le, be = re.findall(r"(\d+): bb", g[0][0])
    check(g == [[f"switchInt(copy _1) -> [{le}: bb3, {be}: bb2, otherwise: bb1];"],
                ["_2 = ParseError::UnsupportedElfEndianness(copy _1);", "_0 = Result::<AnyEndian, ParseError>::Err(move _2);", "goto -> bb4;"],
                ["_0 = Result::<AnyEndian, ParseError>::Ok(const AnyEndian::Big);", "goto -> bb4;"],
                ["_0 = Result::<AnyEndian, ParseError>::Ok(const AnyEndian::Little);", "goto -> bb4;"], ret], "EI_DATA")
    proofs["from_ei_data"] = (f"(n : Nat) : tag {le} {be} n = (match n with | 1 => .inr .little | 2 => .inr .big "
                              "| x => .inl (.unsupported x)) := by cases n with\n  | zero => rfl\n"
                              "  | succ n => cases n with\n    | zero => rfl\n    | succ n => cases n <;> rfl")
    conversions(take, proofs, decl["parse::ParseError"])
    names = {n for _, n in hits.values()}
    check(len(hits) == len(names) == 14 and names <= proofs.keys(), names)
    proof = out / (arch + "-elf-words.lean")
    src = (here / "elf_words.lean.in").read_text()
    proof.write_text(src + "".join(f"theorem {n} {s}\n#print axioms {n}\n" for n, s in proofs.items()) + "end Checked\n")
    check_lean(proof, proofs)
    print(arch, len(hits), "ELF byte operations")
    return hits


def conversions(take, proofs, variants):
    for ty in ("Utf8Error", "TryFromSliceError", "TryFromIntError"):
        name = "from_" + ty
        g = instructions(take(f"parse::from(_1: {ty}) -> ParseError", name))
        ctor, = re.findall(r"ParseError::(\w+)\(", g[0][0])
        zst = ty == "TryFromSliceError"
        arg = "const TryFromSliceError(())" if zst else "copy _1"
        check(g == [[f"_0 = ParseError::{ctor}({arg});", "return;"]], name)
        code, = [tag for variant, tag, shape in variants if variant == ctor and shape == "tuple 0"]
        expected, = [tag for variant, tag, shape in variants if variant == ty and shape == "tuple 0"]
        args, payload = ("(e : Unit)", "()") if zst else ("{E : Type} (e : E)", "e")
        proofs[name] = (f"{args} : (({code}, {payload}) : Nat × _) = ({expected}, e) := by " +
                        ("cases e; rfl" if zst else "rfl"))

    def validate_size(body):
        g = instructions(body)
        a, b = re.fullmatch(r"_6 = \(move _([78]), move _([78])\);", g[2][2]).groups()
        check(a != b and g == [
            [call("_3 = <Self as ParseAt>::size_for(move _1)", 1)],
            ["_4 = Eq(copy _2, copy _3);", "switchInt(copy _4) -> [0: bb2, otherwise: bb3];"],
            ["_7 = copy _2 as u64 (IntToInt);", "_8 = copy _3 as u64 (IntToInt);", f"_6 = (move _{a}, move _{b});",
             "_5 = ParseError::BadEntsize(move _6);", "_0 = Result::<usize, ParseError>::Err(move _5);", "goto -> bb4;"],
            ["_0 = Result::<usize, ParseError>::Ok(copy _2);", "goto -> bb4;"], ret], "entry size")
        return "sizeCheck " + ("true" if a == "8" else "false")

    body = take("ParseAt::validate_entsize(_1: Class, _2: usize) -> Result<usize, ParseError>", "validate_entsize")
    fn = validate_size(body)
    proofs["validate_entsize"] = (f"(n expected : Nat) : {fn} n expected = "
                                  "(if n ≠ expected then .inl (.badSize n expected) else .inr expected) := by\n"
                                  "  by_cases h : n = expected <;> simp [sizeCheck, h]")
    bad = validate_size(body.replace("move _7, move _8", "move _8, move _7"))
    proofs["reversed_size_error"] = f": {bad} 16 24 ≠ .inl (.badSize 16 24) := by decide"
