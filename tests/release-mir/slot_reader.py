"""Recognize the seven path routines by complete release MIR graph.

The patterns include promoted constants and closure bodies. Each $name
binds one byte, field or errno operand in the corresponding Lean expression.
Everything else (including loop entries, exits and call operands) must
match. Abbreviations below expand on the pattern side only.
"""
from pathlib import Path
import re

from file_ops import impl, require

abbrev = {
    "@D": "<alloc::vec::Vec<u8> as Deref>::deref",
    "@I": "alloc::slice::<impl [u8]>::to_vec",
    "@V": "alloc::vec::Vec::<u8>::",
    "@S": "core::slice::<impl [u8]>::",
    "@F": "primitives::files::",
    "@T": "alloc::vec::Vec<u8>",
    "@U": "PointerCoercion(Unsize, Implicit)",
    "@P": "<&[u8] as PartialEq",
    "@A": "core::slice::Iter<'_, ",
    "@B": "core::slice::Split<'_, u8, ",
    "@N": " as Iterator>::",
    "@M": "move _",
    "@C": "copy _",
    "@R": " -> [return: bb",
    "@E": ", unwind unreachable];",
}


def graphs(mir, blocks):
    for name, count in (("cat", 0), ("clean", 2), ("under", 0), ("within", 2),
                        ("relative", 3), ("slot", 0), ("new", 0)):
        base = (impl if name in ("relative", "slot") else "") + name
        if name == "new":
            prefix, = re.findall("^fn (" + impl + r"new)\(_1: &\[u8\], _2: bool\) -> Result<Slot, i32> \{$", mir, re.M)
            base = re.escape(prefix)
        rows = re.findall(r"^(?:fn |const )(" + base + r"(?:\(|::\{closure#|::promoted\[)[^\n]+) \{$", mir, re.M)
        require(sum(bool(re.match(base + r"\(", x)) for x in rows) == 1, name)
        subs = {}
        for n in range(count):
            line, = [x for x in rows if f"::{{closure#{n}}}(" in x]
            loc, = re.findall(r"\{closure@crates/rustbox-sys/src/primitives/files.rs:\d+:\d+: \d+:\d+\}", line)
            subs[f"@{n}"] = loc
        require(len(set(subs.values())) == count, name)
        for row in rows:
            body = blocks(mir, re.escape(row))
            label = re.sub("^" + base, name, row)
            yield label + "\n" + "\n".join(k + " " + " ".join(v) for k, v in body.items()), subs


def generate(mir, blocks):
    source = Path("crates/rustbox-sys/src/primitives/files.rs").read_text()
    for ty, fields in (("Slot", "path base dir rel"),
                       ("Files<'a>", "sys job sealed ancestors source_pins inputs outputs suffix proc link_errors exchange copy_links")):
        raw, = re.findall("struct " + ty + r" \{\n(.*?)\n}", source, re.S)
        require([f.strip().split(":")[0] for f in raw.splitlines()] == fields.split(), raw)
        if ty == "Files<'a>":
            require(raw.splitlines()[4].strip() == "source_pins: Vec<(Vec<u8>, Vec<u8>, Inode)>,", raw)
            require(raw.splitlines()[8].strip() == "proc: Fd,", raw)
    directory = Path(__file__).parent
    patterns = (directory / "Slots.mir.in").read_text().strip().split("\n\n")
    actual = list(graphs(mir, blocks))
    require(len(actual) == len(patterns), len(actual))
    lean = (directory / "Slots.lean.in").read_text()
    for (body, subs), pattern in zip(actual, patterns):
        for symbol, text in {**abbrev, **subs}.items():
            pattern = pattern.replace(symbol, text)
        keys = re.findall(r"\$([a-zA-Z]+)", pattern)
        regex = re.sub(r"\\\$[a-zA-Z]+", r"(\\d+)", re.escape(pattern))
        match = re.fullmatch(regex, body)
        require(match, body.splitlines()[0])
        for key, value in zip(keys, match.groups()):
            if key in ("outputs", "inputs"):
                value = {"5": "inputs", "6": "outputs"}[value]
            elif key == "pinPath":
                value = {"0": "1", "1": "2.1"}[value]
            require("$" + key in lean, key)
            lean = re.sub(r"\$" + key + r"\b", value, lean)
    require("$" not in lean, "unbound MIR parameter")
    return lean
