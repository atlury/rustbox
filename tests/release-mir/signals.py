"""Bind PID 1's signal, pipe, trigger and guard operations to release MIR."""
from pathlib import Path
import re
from values import bodies, instructions, check_lean
from scalar import need


def check_constants(text, types):
    for name, leaf in [("CTL_SOCKET", "ctl.sock"), ("SHUTDOWN_FILE", "shutdown"),
                       ("REBOOT_FILE", "reboot"), ("COMMIT_FILE", "commit")]:
        need(text.count(f'\nconst {name}: &str = const "/run/rust-init/{leaf}";\n') == 1, name)
    need(re.findall(r"^signal::\tControlError\t(.+)$", types, re.M) ==
         ["Rejected\t0\ttuple 0", "Unavailable\t1\ttuple 0"], "control tags")
    block, = re.findall(r"^const trigger_reboot::promoted\[0\]: &rustbox_init_abi::io::ErrorKind = \{\n(.*?)^}", text, re.M | re.S)
    need(instructions(block) == [["_1 = rustbox_init_abi::io::ErrorKind::NotFound;", "_0 = &_1;", "return;"]], block)


def atomics(text):
    names = {}
    for key, name, size, align, data in re.findall(
            r"^(alloc\d+) \(static: (\w+), size: (\d+), align: (\d+)\) \{\n +([0-9a-f ]+)│ .*\n}", text, re.M):
        if name not in "REAL_PID1 SHUTDOWN REBOOT RELOAD CHLD_PENDING SELFPIPE_WR SELFPIPE_RD STOP REPORTS".split():
            continue
        width = 4 if name.startswith("SELFPIPE_") or name == "REPORTS" else 1
        need(size == align == str(width) and bytes.fromhex(data) ==
             bytes([255 if name.startswith("SELFPIPE_") else 0])*width, name)
        need(names.setdefault(key, name) == name, key)
    return names


def match(graph, template, names, constants):
    rows = [re.sub(r"\{(alloc\d+): &Atomic", lambda m: "{"+names[m[1]]+": &Atomic", " ".join(blk)) for blk in graph]
    for i, row in enumerate(rows):
        if "$cases" in template[i]:
            cases = re.fullmatch(r"switchInt\(copy _1\) -> \[((?:\d+: bb\d+, )+)otherwise: bb2\];", row)[1]
            constants["cases"] = "".join(f"if s = {k} then {b} else " for k, b in
                                           re.findall(r"(\d+): bb(\d+)", cases))+"2"
            rows[i] = row.replace(cases, "$cases")
        if "$limit" in template[i]:
            limit = re.search(r"end: (\d+)_i32", row)[1]
            constants["limit"] = limit
            rows[i] = row.replace("end: "+limit+"_i32", "end: $limit_i32")
    need(rows == template, rows)


def validate(arch, files, out):
    folder = Path(__file__).parent
    patterns = (folder/"Signals.mir.in").read_text().strip().split("\n\n")
    entries = [(p.splitlines()[0], p.splitlines()[1:]) for p in patterns]
    constants, hits = {}, {}
    for crate, count in [("rust_init", 17), ("rustbox_sys", 4), ("rustbox_init_abi", 6)]:
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        if crate == "rust_init":
            check_constants(text, (out/(arch+".types")).read_text())
        names = atomics(text)
        group, entries = entries[:count], entries[count:]
        expected = {sig for sig, _ in group}
        for pos, sig, body in bodies(text):
            if sig not in expected:
                continue
            header, template = group.pop(0)
            need(header == sig, sig)
            match(instructions(body), template, names, constants)
            fn = sig[3:].split("(")[0].split("::")[-1]
            if fn == "new" and "ConstEvalCounter;" in body:
                fn = "new_ctfe"
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "signal", "signal_"+fn
        need(not group, group)
    proofs = [n for _, n in hits.values()]
    need(len(set(proofs)) == len(hits) == 27 and not entries, proofs)
    lean = (folder/"Signals.lean.in").read_text()
    for key in ("cases", "limit"):
        lean = lean.replace("$"+key, constants[key])
    dest = out/(arch+"-signals.lean")
    dest.write_text(lean+"".join("#print axioms "+p+"\n" for p in proofs)+"end Checked\n")
    check_lean(dest, proofs)
    print(arch, len(hits), "signal, trigger, self-pipe and mutex operations")
    return hits
