"""Bind the init OpenOptions call chain to complete release graphs."""
import re

from values import bodies, check_lean, here, instructions


def translate(text):
    patterns = (here / "Options.mir.in").read_text().strip().split("\n\n")
    setter, = [p for p in patterns if p.startswith("$setter")]
    patterns.remove(setter)
    patterns.extend(setter.replace("$setter", key).replace("$mask", "$" + key)
                    for key in ("create", "create_new", "append", "truncate"))
    options = r"fs::<impl at crates/rustbox-init-abi/src/fs\.rs:[\d: ]+>::"
    closure = r"\{closure@crates/rustbox-init-abi/src/fs\.rs:[\d: ]+\}"
    rows = list(bodies(text))
    err_span, = re.findall(r"^fn cpath::\{closure#0\}\(_1: (" + closure + r"),", text, re.M)
    promoted, = re.findall(r"^const with_cpath::promoted\[0\]: &u8 = \{\n(.*?)^}", text, re.S | re.M)
    nul, = re.findall(r"_1 = const (\d+)_u8;", promoted)
    if instructions(promoted) != [[f"_1 = const {nul}_u8;", "_0 = &_1;", "return;"]]:
        raise ValueError("unexpected path byte")

    constants, hits = {"nul": int(nul)}, {}
    span = None
    for pattern in patterns:
        header, expected = pattern.replace("$errSpan", err_span).split("\n", 1)
        name = header.split("(")[0].replace("::{closure#0}", "_request")
        prefix = "" if name in ("cvt", "cpath", "cpath_request", "with_cpath") else options
        head = "fn " + prefix + re.escape(header + " {").replace(
            re.escape("$closure"), "(" + closure + ")")
        (offset, sig, body), = [row for row in rows if re.fullmatch(head, row[1])]
        if name == "open_request":
            if re.fullmatch(head, sig)[1] != span:
                raise ValueError("open closure changed")
        elif name == "open":
            (span,) = set(re.findall(closure, body))
        if span:
            expected = expected.replace("$closure", span)
        graph = "\n".join(" ".join(b) for b in instructions(body))
        regex = re.sub(r"\\\$([a-zA-Z_]+?)(?=_[iu]32|_u8|_usize|:)", r"(?P<\1>-?[0-9]+)", re.escape(expected))
        match = re.fullmatch(regex, graph)
        if not match:
            raise ValueError(("unexpected init graph", sig, graph))
        for key, number in match.groupdict().items():
            constants[key] = int(number) % (2**64 if key == "limit" else 2**32)
        hits[text.count("\n", 0, offset) + 1, sig] = "options", "option_" + name
    return constants, hits


def validate(arch, abi, out):
    text = abi.read_text()
    constants, hits = translate(text)
    source = (here / "Options.lean.in").read_text()
    for name, value in constants.items():
        source = source.replace("@" + name + "@", str(value))
    for fn, old, new, key in (("create_new", "192_i32", "64_i32", "create_new"),
                               ("open", "1024_i32", "512_i32", "appendTest"),
                               ("with_cpath", "256_usize", "257_usize", "limit"),
                               ("cvt", "4294967295:", "0:", "failure")):
        (sig,) = [sig for (_, sig), (_, cert) in hits.items() if cert == "option_" + fn]
        start = text.index(sig)
        end = text.index("\n}", start)
        changed, _ = translate(text[:start] + text[start:end].replace(old, new) + text[end:])
        if {k for k in changed if changed[k] != constants[k]} != {key}:
            raise ValueError(("mutation missed", fn))
        source = source.replace("@bad_" + key + "@", str(changed[key]))
    proofs = re.findall(r"^theorem (option_\w+)\b", source, re.M)
    if {cert for _, cert in hits.values()} - set(proofs) or len(hits) != 13 or len(proofs) != 18:
        raise ValueError((hits, proofs))
    proof = out / (arch + "-options.lean")
    proof.write_text(source + "".join(f"#print axioms {n}\n" for n in proofs) + "end Checked\n")
    check_lean(proof, proofs)
    print(arch, len(proofs), "open option theorems including four witnesses for", len(hits), "MIR bodies")
    return {(abi.name, *key): result for key, result in hits.items()}
