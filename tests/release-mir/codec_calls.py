"""Recognize compcol's trait adapters. Trust validated MIR, Rust Box deref,
slice metadata/is_empty, Result::branch/FromResidual and returning callees.
Opaque callee effects include all memory changes. No raw algorithm assumptions.
"""
import re

from values import bodies, check_lean, here, instructions, root

result = "Result<(Progress, Status), error::Error>"
methods = {
    "encode": (["src", "dst"], ", _2: &[u8], _3: &mut [u8]"),
    "decode": (["src", "dst"], ", _2: &[u8], _3: &mut [u8]"),
    "finish": (["dst"], ", _2: &mut [u8]"),
    "reset": ([], ""),
    "set_output_limit": (["limit"], ", _2: u64"),
}


def implementations(path):
    # Anchor the two identically typed generic finish/reset methods by impl.
    source = (root / "engines/compcol/src/traits.rs").read_text().splitlines()
    expanded = (path.parent.parent / "declarations" / path.with_suffix(".rs").name).read_text()
    raw, = re.findall(r"pub struct RawProgress \{([^}]+)\}", expanded)
    if raw.split() != "pub consumed: usize, pub written: usize, pub done: bool,".split():
        raise ValueError("changed RawProgress projections")
    for trait in ("Encoder", "Decoder"):
        for boxed in (False, True):
            decl = (f"impl {trait} for alloc::boxed::Box<dyn {trait} + '_>" if boxed else
                    f"impl<T: Raw{trait}> {trait} for T")
            line, = [i for i, s in enumerate(source, 1) if s == decl + " {"]
            head = f"fn traits::<impl at engines/compcol/src/traits.rs:{line}:1: {line}:{len(decl)+1}>::"
            ty = f"Box<dyn traits::{trait}>" if boxed else "T"
            for method, (args, params) in methods.items():
                if method == "encode" and trait == "Decoder" or method in ("decode", "set_output_limit") and trait == "Encoder":
                    continue
                ret = result if "dst" in args else "()"
                yield f"{head}{method}(_1: &mut {ty}{params}) -> {ret} {{", (trait, boxed, method, args)


def require(test, where):
    if not test:
        raise ValueError(("unexpected codec MIR", where))


def conversion(graph, step):
    """Recognize the complete success/error CFG. Translate comparisons, result
    projections and status constants independently of the public contract."""
    finish = step == "finish"
    decode = step == "decode"
    flow = 3 if finish else 4
    base = 10 if finish else 17 if decode else 13
    join = 19 if decode else 9
    status = flow + 4
    require(len(graph) == join + 2 and graph[1:4] == [
        [f"_{flow} = <Result<RawProgress, error::Error> as Try>::branch(move _{flow+1}) -> [return: bb2, unwind unreachable];"],
        [f"_{flow+2} = discriminant(_{flow});", f"switchInt(move _{flow+2}) -> [0: bb4, 1: bb5, otherwise: bb3];"],
        ["unreachable;"]
    ] and graph[5:7] == [
        [f"_{flow+3} = copy ((_{flow} as Break).0: core::result::Result<core::convert::Infallible, error::Error>);",
         f"_0 = <{result} as FromResidual<Result<Infallible, error::Error>>>::from_residual(move _{flow+3}) -> [return: bb6, unwind unreachable];"],
        [f"goto -> bb{join+1};"]
    ], "Try")
    fields = [f"_{base+i} = copy (((_{flow} as Continue).0: traits::RawProgress).{i}: {ty});"
              for i, ty in enumerate(("usize", "usize", "bool"))]
    require(graph[4][:3] == fields, "fields")
    if finish or decode:
        require(graph[4][3:] == [f"switchInt(copy _{base+2}) -> [0: bb8, otherwise: bb7];"], "done")

    def arm(i, target):
        match = re.fullmatch(f"_{status} = const Status::(OutputFull|InputEmpty|StreamEnd);", graph[i][0])
        require(match and graph[i][1:] == [f"goto -> bb{target};"], i)
        return "." + match[1]

    if finish:
        expr = f"if p.done then {arm(7, 9)} else {arm(8, 9)}"
    else:
        flag, yes = (13, 15) if decode else (9, 7)
        test = graph[14] if decode else graph[4][3:]
        cmp = re.fullmatch(rf"_{flag} = (Ge|Gt)\(copy _{base}, move _{flag+1}\);", test[1])
        require(cmp and test[0] == f"_{flag+1} = PtrMetadata(copy _2);" and
                test[2:] == [f"switchInt(move _{flag}) -> [0: bb{yes+1}, otherwise: bb{yes}];"], "input")
        op = {"Ge": "≥", "Gt": ">"}[cmp[1]]
        expr = f"if p.consumed {op} n then {arm(yes, yes+2)} else {arm(yes+1, yes+2)}"
    if decode:
        require(graph[8:12] == [
            ["_10 = PtrMetadata(copy _3);", "_9 = Eq(copy _18, move _10);",
             "switchInt(move _9) -> [0: bb13, otherwise: bb9];"],
            ["_12 = &(*_3);", "_11 = core::slice::<impl [u8]>::is_empty(move _12) -> [return: bb10, unwind unreachable];"],
            ["switchInt(move _11) -> [0: bb12, otherwise: bb11];"], ["goto -> bb14;"]
        ] and graph[13] == ["goto -> bb14;"] and graph[17:19] == [["goto -> bb18;"], ["goto -> bb19;"]], "output")
        expr = (f"if p.done then {arm(7, 19)} else if p.written = cap then "
                f"(if cap = 0 then ({expr}) else {arm(12, 18)}) else ({expr})")

    pair = re.fullmatch(rf"_{base-1} = Progress \{{ consumed: (.*), written: (.*) \}};", graph[join][0])
    require(pair and graph[join][1:] == [
        f"_{base-2} = (move _{base-1}, move _{status});",
        f"_0 = Result::<(Progress, Status), error::Error>::Ok(move _{base-2});",
        f"goto -> bb{join+1};"
    ] and graph[-1] == ["return;"], "reply")
    values = {"const 0_usize": "0", f"copy _{base}": "p.consumed", f"copy _{base+1}": "p.written"}
    return f"fun p => ({values[pair[1]]}, {values[pair[2]]}, {expr})"


def theorem(name, graph, trait, boxed, method, args):
    wrapper = not boxed and "dst" in args
    frame = ["self"] + args
    receiver = "self"
    prefix = []
    if boxed:
        ptr = len(frame) + 1
        receiver = "unbox self"
        frame.append(receiver)
        prefix = [f"_{ptr+2} = no_retag copy ((*_1).0: core::ptr::Unique<dyn traits::{trait}>);",
                  f"_{ptr+1} = copy _{ptr+2} as *const dyn traits::{trait} (BoxDerefTransmute);",
                  f"_{ptr} = &mut (*_{ptr+1});"]
    require(graph and graph[0][:-1] == prefix, name)
    dest = len(args) + 3 if wrapper else 0
    call = re.fullmatch(rf"_{dest} = (<(?:dyn traits::\w+|T) as (?:traits::)?\w+>::\w+)"
                        r"\(((?:move|copy) _\d+(?:, (?:move|copy) _\d+)*)\) -> "
                        r"\[return: bb1, unwind unreachable\];", graph[0][-1])
    require(call, name)
    # The length tests read the original slices after the raw operation.
    # Require precisely those operands to survive the call.
    kinds = ["move"] * (1 + len(args))
    if wrapper and method != "finish":
        kinds[1] = "copy"
        if method == "decode":
            kinds[2] = "copy"
    require(re.findall(r"move|copy", call[2]) == kinds, "borrowed arguments")
    slots = [int(v)-1 for v in re.findall(r"_(\d+)", call[2])]
    require(all(0 <= i < len(frame) for i in slots), name)
    operands = ", ".join([receiver] + args)
    expected = (f"<dyn traits::{trait} as traits::{trait}>::{method}" if boxed
                else f"<T as Raw{trait}>::raw_{method}")
    actual = f'invoke call "{call[1]}" [{", ".join(frame)}] {slots}'
    wanted = f'call "{expected}" [{operands}]'
    inputs = f'({" ".join(["self"] + args)} : Nat)' + (" (unbox : Nat → Nat)" if boxed else "")
    if not wrapper:
        require(graph[1:] == [["return;"]], name)
        return (f"theorem {name} {{R : Type}} (call : String → List Nat → R) {inputs} :\n"
                f"    {actual} = {wanted} := by rfl\n")
    expr = conversion(graph, method)
    sizes = "0 0" if method == "finish" else "n cap" if method == "decode" else "n 0"
    sizes_arg = {"finish": "", "encode": " (n : Nat)", "decode": " (n cap : Nat)"}[method]
    return (f"theorem {name} {{S E : Type}} (call : String → List Nat → S × (E ⊕ Raw)) {inputs}{sizes_arg} :\n"
            f"    adapt ({expr}) ({actual}) = contract .{method} {sizes} ({wanted}) := by\n"
            f"  apply preserve .{method} {sizes}\n  intro p\n  simp only [expected]\n  grind\n")


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("compcol-")]
    contracts = dict(implementations(path))
    text = path.read_text()
    source = (here / "Codec.lean.in").read_text()
    hits, proofs = {}, []
    for pos, sig, body in bodies(text):
        if sig not in contracts:
            continue
        trait, boxed, method, args = contracts[sig]
        name = f"codec_{'box' if boxed else 'raw'}_{trait}_{method}"
        source += theorem(name, instructions(body), trait, boxed, method, args)
        proofs.append(name)
        hits[path.name, text.count("\n", 0, pos)+1, sig] = "codec", name
        if not boxed and method == "decode":
            for witness, before, after in [
                ("miss_empty_input", "Ge(copy _17", "Gt(copy _17"),
                ("wrong_output_count", "written: copy _18", "written: copy _17")
            ]:
                require(body.count(before) == 1, witness)
                expr = conversion(instructions(body.replace(before, after)), method)
                source += (f"theorem {witness} : let n := 1; let cap := 0; let p : Raw := ⟨1, 0, false⟩\n"
                           f"    (({expr}) : Raw → Reply) p ≠ expected .decode n cap p := by decide\n")
                proofs.append(witness)
    require(len(hits) == len(contracts) == 14 and len(set(proofs)) == 16, proofs)
    dest = out / (arch + "-codec.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "compcol trait adapters and two disagreement witnesses")
    return hits
