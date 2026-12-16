"""Release contracts for scanner normalization and derivatives."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean, declarations
from sys_calls import check

here = Path(__file__).parent


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("rustbox_sedes-")]
    text = path.read_text()
    table = declarations(out/(arch+".types"))[path.stem]
    tags = ["Null", "Empty", "Set", "Cat", "Alt", "Star"]
    check(table["scanner::ScannerRegex"] == [[tag, str(i), "unit" if i<2 else "tuple 0"]
                                            for i, tag in enumerate(tags)], "scanner variants")
    pending, hits = {}, {}
    for item in (here/"Scanner.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "scanner", name
    names = ["starLaw", "catLaw", "altLaw", "derivative", "setsLaw"]
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "scanner coverage")
    dest = out/(arch+"-scanner.lean")
    dest.write_text((here/"Scanner.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"scanner contracts")
    return hits
