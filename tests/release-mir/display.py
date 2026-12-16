"""Match plain format! closures to their ordered arguments and encoded template."""
import ast
import re
import bindings
from values import bodies, instructions, declarations, quote, check_lean, here


def spec(sig):
    if not (pair := bindings.expression(sig)):
        return
    text, value = pair
    wrapper = "ControlError::Unavailable"
    tagged = text.startswith(wrapper+"(")
    if tagged:
        text = text[len(wrapper)+1:]
    fmt = re.match(r'(?:alloc::)?format!\("([ -!#-\[\]-~]*)"((?:, *\w+(?:\.\w+)*(?:\(\))?)*)\)(\.into_bytes\(\))?\s*[,);}]', text)
    if not fmt or not re.fullmatch(r"(?:[^{}]|\{\w*(?::\?)?\})+", fmt[1]):
        return
    if tagged and (fmt[3] or text[fmt.end()-1] != ")"):
        return
    parts = re.split(r"\{(\w*(?::\?)?)\}", fmt[1])
    positional = iter(re.findall(r", *(\S+?)(?=,|$)", fmt[2]))
    args = []
    for slot in parts[1::2]:
        name = slot.removesuffix(":?") or next(positional, "")
        if not name or "(" in name and not name.endswith(".display()"):
            return
        args.append(("debug " if slot.endswith(":?") else "")+value(name))
    if args and all(arg not in ("$", "debug $") for arg in args) and next(positional, None) is None:
        return parts[::2], args, wrapper if tagged else bool(fmt[3])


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
    tagged = re.fullmatch(r"_0 = ControlError::Unavailable\(move (_\d+)\);", steps[-1])
    if tagged:
        if types["_0"] != "signal::ControlError" or types[tagged[1]] != "alloc::string::String":
            return
        end = tagged[1]
        steps.pop()
    elif not re.fullmatch(r"(?:alloc::vec::)?Vec<u8>" if byte else r"(?:alloc::string::)?String", types["_0"]):
        return
    if byte:
        end = byte[1]
        steps.pop()
    temp = None
    while steps:
        stmt = steps[0]
        if m := re.fullmatch(r"(_\d+) = (?:core::)?fmt::rt::Argument::<'_>::new_(display|debug)::<(.+)>\(move (_\d+)\);", stmt):
            slot, kind, ty, ref = m.groups()
            ty = {"ParseIntError": "core::num::ParseIntError", "CompressError": "zrip_core::CompressError",
                  "DecompressError": "zrip_core::DecompressError",
                  "TlsError": "rustbox_fetch::tls13::TlsError", "HttpError": "rustbox_fetch::http_client::HttpError",
                  "Cow<'_, str>": "alloc::borrow::Cow<'_, str>"}.get(ty, ty)
            if slot in shown or slot in regs or types[ref] != "&"+ty:
                return
            shown[slot] = ("debug " if kind == "debug" else "")+regs[ref][0]
        elif m := re.fullmatch(r"(_\d+) = Path::display\(move (_\d+)\);", stmt):
            if temp:
                return
            temp, ref = m.groups()
            if (shown or temp in regs or types[temp] != "alloc::borrow::Cow<'_, str>" or
                    types[ref] != "&rustbox_init_abi::fs::Path"):
                return
            regs[temp] = regs[ref][0]+".display()", types[temp]
        elif m := re.fullmatch(r"(_\d+) = ((?:no_retag copy |copy |&).+);", stmt):
            if m[1] in regs or m[1] in shown:
                return
            regs[m[1]] = operand(m[2])[0], types[m[1]]
        else:
            break
        steps.pop(0)
    if temp:
        if len(steps) != 6 or steps.pop(-2) != f"drop({temp});":
            return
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
    return list(raw), list(shown.values()), "ControlError::Unavailable" if tagged else bool(byte)


def theorem(want, got):
    pieces, names, to_bytes = want
    raw, actual, converted = got
    if converted != to_bytes:
        raise ValueError("wrong format result type")
    result = str(list(pieces[-1].encode()))
    for literal, name in reversed(list(zip(pieces, names))):
        result = f"{list(literal.encode())} ++ (read {quote(name)} ++ ({result}))"
    if isinstance(converted, str):
        return (f"(read : String → List Nat) : (render read {len(raw)} {raw} "
                f"[{', '.join(map(quote, actual))}]).map (Prod.mk {quote(converted)}) = "
                f"some ({quote(to_bytes)}, {result}) := by rfl")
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
            if key in checked or not ("new_display" in body or "new_debug" in body) or "closure@" not in sig:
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
    if len(hits) < 75 or len(claims) < 60:
        raise ValueError(("lost display closures", len(hits)))
    check_lean(proof, claims.values())
    print(arch, len(hits), "format closures", len(claims), "template proofs")
    return hits
