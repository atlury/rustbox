"""Connect dense enum indexing and checked register conversion to emitted table data."""
import ast
import re
from pathlib import Path
from abi import graph
from numeric import table_words
from values import bodies, check_lean, declarations, lookup

here = Path(__file__).parent
tables = (
    ("OperandWidth", "bits", "[u16; 4]", "WIDTH_BITS", 139),
    ("ElementType", "base", "ElementBase", "EL_BASE", 38),
    ("ElementType", "bits", "u16", "EL_BITS", 38),
    ("Register", "class", "RegisterClass", "REG_CLASS", 364),
    ("u16", "from_raw", "Register", "REG_ALL", 364),
)


def contents(name, kind, n, source, text, types):
    ty = re.escape(f"[{kind}; {n}]")
    initializer, = re.findall(rf"\bstatic {name}: {ty} =\s*(\[.*?\]);", source, re.S)
    lanes = 4 if kind == "[u16; 4]" else 1
    width = 2 if "u16" in kind or kind == "Register" else 1
    slot, words = table_words(text, name, n*width*lanes, width)
    if "u16" in kind:
        expected = ast.literal_eval(initializer)
    else:
        tags = {v:int(tag) for v, tag, shape in lookup(types, kind) if shape == "unit"}
        expected = [tags[x.strip().removeprefix(kind+"::")] for x in initializer[1:-1].split(",")]
    if len(expected) != n or (name == "REG_ALL" and expected != list(range(1, n+1))):
        raise ValueError(name)
    actual = words if lanes == 1 else [words[i:i+lanes] for i in range(0, len(words), lanes)]
    return slot, actual, expected


def indexing(slot, elem, n, one, ctfe):
    reg = 4 + one
    tag = reg + ctfe
    idx = 3 + one
    test = tag + 1
    return (f"_2 = const {{{slot}: &[{elem}; {n}]}}; " +
            (f"_{reg} = copy _1; " if ctfe else "") +
            f"_{tag} = discriminant(_{reg if ctfe else 1}); _{idx} = move _{tag} as usize (IntToInt); " +
            ("_3 = Sub(move _4, const 1_usize); " if one else "") +
            f"_{test} = Lt(copy _3, const {n}_usize); "
            f'assert(move _{test}, "index out of bounds: the length is {{}} but the index is {{}}", '
            f"const {n}_usize, copy _3) -> [success: bb1, unwind unreachable];\n_0 = copy (*_2)[_3]; return;")


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("binbun_x86-")]
    text = path.read_text()
    source = (path.parent.parent/"declarations"/(path.stem+".rs")).read_text()
    types = declarations(out/(arch+".types"))[path.stem]
    raw = (here/"Register.mir.in").read_text().strip().split("\n\n")
    lean = (here/"Indexed.lean.in").read_text()
    proofs = ["ordinal", "register", "dense"]
    hits = {}
    for owner, op, elem, name, n in tables:
        slot, actual, expected = contents(name, elem, n, source, text, types)
        convert = name == "REG_ALL"
        one = int(owner == "Register")
        ty = "Register" if convert else owner
        rows = lookup(types, ty)
        if len(rows) != n or any(row[1:] != [str(i), "unit"] for i, row in enumerate(rows, one+convert)):
            raise ValueError(ty)
        ret = "Option<Register>" if convert else elem
        suffix = f"::{op}(_1: {owner}) -> {ret} {{"
        seen = set()
        for pos, sig, body in bodies(text):
            if not sig.endswith(suffix):
                continue
            ctfe = text.endswith("// MIR FOR CTFE\n", 0, pos)
            pattern = raw[ctfe].replace("@slot@", slot) if convert else indexing(slot, elem, n, one, ctfe)
            if ctfe in seen or graph(body) != pattern:
                raise ValueError((sig, ctfe))
            seen.add(ctfe)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "indexed", name
        if len(seen) != 2:
            raise ValueError((suffix, seen))
        if elem == "[u16; 4]":
            if any(len(row) != 4 or any(not 0 <= x < 65536 for x in row) for row in expected):
                raise ValueError(name)
            actual, expected = ([sum(v << (16*i) for i, v in enumerate(row)) for row in seq]
                                for seq in (actual, expected))
        if convert:
            claim = f"({actual} : List Nat) = List.range' 1 364 := by decide"
        else:
            claim = (f"agrees {actual} {expected} {one} {n} := by\n"
                     "  exact dense _ _ _ _ rfl rfl (by decide)")
        lean += f"\ntheorem {name} : {claim}\n#print axioms {name}\n"
        proofs.append(name)
    dest = out/(arch+"-indexed.lean")
    dest.write_text(lean)
    check_lean(dest, proofs)
    print(arch, len(hits), "enum table bodies and", sum(x[-1] for x in tables), "rows")
    return hits
