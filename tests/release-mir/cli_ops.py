"""Bind CLI number parsing pipelines and their callbacks to independent ranges and errors.

Trust validated release MIR, standard all-is_ascii_digit, UTF-8 and typed decimal recognition
(before range checks), integer display, Option/Result and successful allocation.
For generic FromStr assume a returning parser. Model fail by its call arguments.
"""
import re

from fs_ops import call
from values import bodies, check_lean, here, instructions, quote

# Minimum, maximum (inclusive), and user-visible diagnostic. For T the
# underlying FromStr supplies the complete success/failure decision.
contracts = {
    "console_more::count": (1, 2**64-1, "expected a positive number"),
    "fmt::number": (0, 2**64-1, "fmt: invalid width"),
    "int": (0, 2**64-1, "invalid numeric argument"),
    "uint": (0, 2**64-1, "shuf: invalid integer"),
    "positive": (1, 2**32-1, "expected positive integer"),
    "scheduler::number": (0, 2**31-1, "expected nonnegative integer"),
    "peer::number": (1, 65535, "expected a positive 16-bit number"),
    "sectors": (1, 2**64-1, "expected positive sector count"),
    "storage_more::number": None,
    "csplit::integer": (None, None, "invalid csplit number"),
    "helpers::number": (None, None, "invalid numeric argument"),
    "join::index": None,  # field and device specs live in the Lean template
}
R, O, S = "core::result::Result", "core::option::Option", "alloc::string::String"


def equal(got, want):
    if got != want:
        raise ValueError(("unexpected CLI number parser", got, want))


def error(graph, block, local):
    msg, = re.findall(r'const ("[a-z0-9 :\-]+")', graph[block][0])
    op = call(f"_{local} = <&str as Into<{S}>>::into(const {msg})", block+1)
    return msg, [op]


def decode(name, group):
    """Match all edges, arguments and callback bodies. Return the Lean interface and term."""
    sig, code = group[name]
    g = instructions(code)
    string = name == "sectors"
    fatal = name == "helpers::number"
    device = name == "storage_more::number"
    join = name == "join::index"
    t = "T" if fatal else re.search(r"Result<(usize|u16|u32|i32|u64|T),", sig)[1]
    ret = "T" if fatal else f"{R}<{t}, {S}>"
    arg = "&str" if string else "&[u8]"
    equal(sig, f"fn {name}(_1: {arg}) -> {ret} {{")
    closures = []

    def callback(rest):
        key = name + "::{closure#" + str(len(closures)) + "}"
        header, body = group[key]
        tag, = re.findall(r"\{closure@applets/primitives/src/[^}]+\}", header)
        equal(header, f"fn {key}(_1: {tag}{rest} {{")
        if tag in closures:
            raise ValueError(("duplicate closure", tag))
        closures.append(tag)
        return tag, instructions(body)

    def parse(src, temp):
        e = "<T as FromStr>::Err" if t == "T" else "ParseIntError"
        return [[call(f"_{temp} = core::str::<impl str>::parse::<{t}>(move _{src})", 1)],
                [call(f"_{0 if src == 2 else 3} = {R}::<{t}, {e}>::ok(move _{temp})", 2)]]

    steps = []
    if string:
        steps = parse(1, 4)
    else:
        cb, inner = callback(f", _2: &str) -> {O}<{t}>")
        equal(inner, parse(2, 3) + [["return;"]])
        x = 9 if join else 4 if len(g) == 5 else 5
        utf = f"_{x} = from_utf8({'copy' if device else 'move'} _1)"
        if join:
            bad, branch = error(g, 4, 5)
            digit = "core::num::<impl u8>::is_ascii_digit"
            steps = [[call("_4 = core::slice::<impl [u8]>::iter(copy _1)", 1)],
                     ["_3 = &mut _4;", call("_2 = <core::slice::Iter<'_, u8> as Iterator>::all::"
                                             f"<for<'a> fn(&'a u8) -> bool {{{digit}}}>(move _3, {digit})", 2)],
                     ["switchInt(move _2) -> [0: bb4, otherwise: bb3];"], [call(utf, 6)], branch,
                     [f"_0 = {R}::<usize, {S}>::Err(move _5);", "goto -> bb11;"]]
        else:
            steps = [[call(utf, 1)]]
        steps += [[call(f"_{x-1} = {R}::<&str, core::str::Utf8Error>::ok(move _{x})", len(steps)+1)],
                  [call(f"_{x-2} = {O}::<&str>::and_then::<{t}, {cb}>(move _{x-1}, const ZeroSized: {cb})",
                        len(steps)+2)]]

    keep = "true"
    if join:
        cb, inner = callback(f", _2: usize) -> {O}<usize>")
        delta, = re.findall(r"const (\d+)_usize", inner[0][0])
        equal(inner, [[call(f"_0 = core::num::<impl usize>::checked_sub(move _2, const {delta}_usize)", 1)],
                      ["return;"]])
        steps += [[call(f"_6 = {O}::<usize>::and_then::<usize, {cb}>(move _7, const ZeroSized: {cb})", 9)]]
    elif len(g) > 5:
        cb, inner = callback(f", _2: &{t}) -> bool")
        env, create = "const ZeroSized: " + cb, []
        if device:
            equal(inner, [["_9 = &_2;", call("_11 = core::fmt::rt::Argument::<'_>::new_display::<&u32>(move _9)", 1)],
                          ["_10 = [move _11];", "_12 = &_10;",
                           call(r"""_8 = Arguments::<'_>::new::<2, 1>(const b"\xc0\x00", move _12)""", 2)],
                          [call("_7 = alloc::fmt::format(move _8)", 3)], [call(f"_6 = must_use::<{S}>(move _7)", 4)],
                          ["_5 = &_6;", call(f"_4 = {S}::as_bytes(move _5)", 5)],
                          ["_3 = &_4;", "_13 = no_retag copy (_1.0: &&[u8]);",
                           call("_0 = <&[u8] as PartialEq>::eq(move _3, move _13)", 6)],
                          [call("drop(_6)", 7)], ["return;"]])
            env, create, keep = "move _6", ["_7 = &_1;", f"_6 = {cb} {{ v: copy _7 }};"], "decide (display n = bytes)"
        else:
            op, mode, k = re.fullmatch(r"_0 = (Gt|Ge)\((copy|move) _3, const (\d+)_" + t + r"\);", inner[0][1]).groups()
            equal(inner, [["_3 = copy (*_2);", f"_0 = {op}({mode} _3, const {k}_{t});", "return;"]])
            keep = f"decide (n {'>' if op == 'Gt' else '≥'} {k})"
        steps += [create + [call(f"_2 = {O}::<{t}>::filter::<{cb}>(move _3, {env})", len(steps)+1)]]

    if string or device or name == "peer::number":
        slot = 5 if string else 8 if device else 6
        msg, block = error(g, len(steps), slot)
        steps.append(block)
        end = f"ok_or::<{S}>(move _2, move _{slot})"
    elif fatal:
        cb, inner = callback(") -> T")
        status, msg = re.fullmatch(r'_2 = fail\(const (\d+)_i32, const ("[ a-z]+")\) -> unwind unreachable;',
                                    inner[0][0]).groups()
        equal(inner, [[inner[0][0]]])
        end = f"unwrap_or_else::<{cb}>(move _2, const ZeroSized: {cb})"
    else:
        cb, inner = callback(f") -> {S}")
        msg, block = error(inner, 0, 0)
        equal(inner, [block, ["return;"]])
        end = f"ok_or_else::<{S}, {cb}>(move _{6 if join else 2}, const ZeroSized: {cb})"
    steps.append([call(f"_0 = {O}::<{t}>::{end}", len(steps)+1)])
    equal(g, steps + ([["goto -> bb11;"]] if join else []) + [["return;"]])
    if join:
        return f"joinIndex d v x {delta} {bad} {msg}"
    if t == "T":
        return f"generic v x ({'some '+status if fatal else 'none'}, {msg})"
    lo = -(2**31) if t == "i32" else 0
    hi = 2**{"usize": 64, "u64": 64, "u32": 32, "u16": 16, "i32": 31}[t]-1
    var = "n" if keep.startswith("decide") else "_"
    return f"run {'true' if string else 'v'} x ({lo}) {hi} (fun {var} => {keep}) {msg}"


def contract(name, proof, term):
    binder = "(v : Bool) (x : Option Int)"
    if name == "join::index":
        return (f"theorem {proof} (d : Bool) {binder} : {term} = field d v x := by\n"
                "  cases d <;> cases v <;> cases x <;> simp [joinIndex, field, Option.filter] <;> grind\n")
    if name == "storage_more::number":
        return (f"theorem {proof} {binder} (bytes : List UInt8) (display : Int → List UInt8) : {term} =\n"
                "    device v x bytes display := by\n"
                "  cases v <;> cases x <;> simp [run, device, Option.filter] <;> grind\n")
    low, high, error_text = contracts[name]
    if low is None:
        status = "some 64" if name == "helpers::number" else "none"
        return (f"theorem {proof} {{α : Type}} (v : Bool) (x : Option α) : {term} =\n"
                f"    (match x with | some k => if v then .ok k else .error ({status}, {quote(error_text)})\n"
                f"                  | none => .error ({status}, {quote(error_text)})) := by\n"
                "  cases v <;> cases x <;> rfl\n")
    valid = "v"
    if name == "sectors":
        binder, valid = "(x : Option Int)", "true"
    return (f"theorem {proof} {binder} : {term} = spec {valid} x {low} {high} {quote(error_text)} := by\n"
            "  apply bounds\n  intro n\n  simp <;> omega\n")


# Re-decode the mutated callback and exhibit a concrete disagreement.
mutations = {
    "positive": ("Gt(", "Ge(", "(some 0)"),
    "join::index": ("1_usize", "0_usize", "(some 1)"),
    "uint": ("invalid integer", "invalid number", "none"),
}


def validate(arch, files, out):
    source = (here / "cli_ops.lean.in").read_text()
    hits, proofs = {}, []
    for path in files:
        if path.name.split("-")[0] != "rustbox_primitives":
            continue
        text = path.read_text()
        group, roots = {}, {}
        for pos, sig, body in bodies(text):
            name = sig[3:].split("(")[0]
            if name.split("::{closure")[0] not in contracts:
                continue
            if name in group:
                raise ValueError(("duplicate parser", name))
            group[name] = sig, body
            if name in contracts:
                roots[name] = path.name, text.count("\n", 0, pos)+1, sig
        for name, key in roots.items():
            proof = "parse_" + name.replace("::", "_")
            try:
                term = decode(name, group)
            except (AttributeError, IndexError, KeyError, TypeError, ValueError) as exc:
                raise ValueError(("unrecognized CLI parser", name)) from exc
            source += contract(name, proof, term)
            hits[key] = "cli_ops", proof
            proofs.append(proof)
            if name in mutations:
                before, after, args = mutations[name]
                cb = name + "::{closure#1}"
                sig, body = group[cb]
                altered = {**group, cb: (sig, body.replace(before, after))}

                def sample(expr):
                    return expr.replace(" d ", " true ").replace(" v x ", " true " + args + " ")

                proofs.append(proof + "_changed")
                disagree = "simp [run] at h" if name == "uint" else "cases h"
                source += (f"theorem {proof}_changed : {sample(decode(name, altered))} ≠ {sample(term)} := by\n"
                           f"  intro h\n  {disagree}\n")
    if len(hits) != len(contracts) or len(set(proofs)) != len(hits)+len(mutations):
        raise ValueError(("incomplete CLI parser contracts", proofs))
    dest = out / (arch + "-cli-ops.lean")
    dest.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "CLI number parser contracts and three mutation witnesses")
    return hits
