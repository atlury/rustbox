"""Match plain format! closures to their ordered arguments and encoded template."""
import ast
import re
import bindings
from values import bodies, instructions, declarations, quote, check_lean, here


def spec(sig):
    if not (pair := bindings.expression(sig)):
        return
    text, value = pair
    fmt = re.match(r'(?:alloc::)?format!\("([ -!#-\[\]-~]*)"((?:, *\w+(?:\.\w+)*)*)\)(\.into_bytes\(\))?\s*[,);}]', text)
    if not fmt or not re.fullmatch(r"(?:[^{}]|\{\w*\})+", fmt[1]):
        return
    parts = re.split(r"\{(\w*)\}", fmt[1])
    positional = iter(re.findall(r", *(\S+?)(?=,|$)", fmt[2]))
    args = [value(x or next(positional, "")) for x in parts[1::2]]
    if args and "$" not in args and next(positional, None) is None:
        return parts[::2], args, bool(fmt[3])


def program(sig, body, table, tables):
    data = bindings.linear(sig, body, instructions(body), table, tables, cleanup=False)
    if not data:
        return
    regs, operand, steps, _ = data
    shown = {}
    types = dict(re.findall(r"^    let (?:mut )?(_\d+): (.*);$", body.partition("    bb0:")[0], re.M))
    # These owned arguments require cleanup after producing the result.
    if regs.get("_2", (None, None))[1] in ("String", "alloc::string::String", "rustbox_init_abi::io::Error",
                                          "FromUtf8Error", "NulError"):
        if steps[-1:] != ["drop(_2);"]:
            return
        steps.pop()
    end = "_0"
    byte = re.fullmatch(r"_0 = (?:alloc::string::)?String::into_bytes\(move (_\d+)\);", steps[-1])
    if not re.fullmatch(r"(?:alloc::vec::)?Vec<u8>" if byte else r"(?:alloc::string::)?String", types["_0"]):
        return
    if byte:
        end = byte[1]
        steps.pop()
    while steps:
        stmt = steps[0]
        if m := re.fullmatch(r"(_\d+) = (?:core::)?fmt::rt::Argument::<'_>::new_display::<(.+)>\(move (_\d+)\);", stmt):
            slot, ty, ref = m.groups()
            if ty == "ParseIntError":
                ty = "core::num::ParseIntError"
            if slot in shown or slot in regs or types[ref] != "&"+ty:
                return
            shown[slot] = regs[ref][0]
        elif m := re.fullmatch(r"(_\d+) = ((?:no_retag copy |copy |&).+);", stmt):
            if m[1] in regs or m[1] in shown:
                return
            regs[m[1]] = operand(m[2])[0], types[m[1]]
        else:
            break
        steps.pop(0)
    if not shown or len(steps) != 5:
        return
    tail = re.fullmatch(
        r"(_\d+) = \[((?:move _\d+, )*move _\d+)\]; (_\d+) = &\1; "
        r"(_\d+) = (?:core::fmt::)?Arguments::<'_>::new::<(\d+), (\d+)>\(const "
        r'(b"(?:[^"\\]|\\.)*"), move \3\); (_\d+) = (?:alloc::fmt::)?format\(move \4\); '
        + end + r" = (?:core::hint::)?must_use::<(?:alloc::string::)?String>\(move \8\);", " ".join(steps))
    if not tail:
        return
    slots = re.findall(r"_\d+", tail[2])
    temps = tail.group(1, 3, 4, 8) + (end,)
    if len(set(temps)) != 5 or any(reg in regs or reg in shown for reg in temps):
        return
    raw = ast.literal_eval(tail[7])
    if slots != list(shown) or (len(raw), len(slots)) != (int(tail[5]), int(tail[6])):
        return
    return list(raw), list(shown.values()), bool(byte)


def theorem(want, got):
    pieces, names, to_bytes = want
    raw, actual, converted = got
    if converted != to_bytes:
        raise ValueError("wrong format result type")
    result = str(list(pieces[-1].encode()))
    for literal, name in reversed(list(zip(pieces, names))):
        result = f"{list(literal.encode())} ++ (read {quote(name)} ++ ({result}))"
    return (f"(read : String → List Nat) : render read {len(raw)} {raw} "
            f"[{', '.join(map(quote, actual))}] = some ({result}) := by rfl")


def discover(arch, files, out, checked):
    layout = declarations(out/(arch+".types"))
    tables = bindings.crate_layouts(layout)
    for f in files:
        text = f.read_text()
        line, last = 1, 0
        for pos, sig, body in bodies(text):
            line += text.count("\n", last, pos)
            last = pos
            key = f.name, line, sig
            if key in checked or "new_display" not in body or "closure@" not in sig:
                continue
            if want := spec(sig):
                try:
                    got = program(sig, body, layout[f.stem], tables)
                except (IndexError, KeyError):
                    continue
                if got:
                    yield key, want, got


def validate(arch, files, out, checked):
    hits, claims = {}, {}
    for key, want, got in discover(arch, files, out, checked):
        name = claims.setdefault(theorem(want, got), f"display{len(claims)}")
        hits[key] = "display", name
    proof = out / (arch+"-display.lean")
    with proof.open("w") as lean:
        print((here/"display.lean.in").read_text(), file=lean)
        for claim, name in claims.items():
            print(f"theorem {name} {claim}\n#print axioms {name}", file=lean)
    if len(hits) < 56:
        raise ValueError(("lost display closures", len(hits)))
    check_lean(proof, claims.values())
    print(arch, len(hits), "format closures", len(claims), "template proofs")
    return hits
