"""Release contracts for the byte-oriented sed script reader."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean, declarations
from sys_calls import check

here = Path(__file__).parent


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("rustbox_sedes-")]
    text = path.read_text()
    table = declarations(out/(arch+".types"))[path.stem]
    check(table["script::Rd"] == [["named d p"]], "reader fields")
    for ty, tags, kind in (("ParseError","Bad MissingLabel Refused","tuple 0"),
                           ("Text","Buffer Replacement Regex","unit")):
        check(table["script::"+ty] == [[t,str(i),kind] for i,t in enumerate(tags.split())], ty)
    for key, value in (
        ("::match_slash::promoted[0]: &core::ops::Range<i32>",
         "core::ops::Range::<i32> { start: const 0_i32, end: const 256_i32 }"),
        ("const normalize_text::promoted[0]: &Text", "Text::Buffer"),
    ):
        _, block = text.split(key+" = {")
        code = block.split("bb0: {", 1)[1].split("\n}", 1)[0]
        check(" ".join(code.split()) == "_1 = "+value+"; _0 = &_1; return; }", key)
    pending, hits = {}, {}
    for item in (here/"SedScript.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "sed_script", name
    names = "number terminator label bracket slash unescape script".split()
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "script reader coverage")
    dest = out/(arch+"-sed-script.lean")
    dest.write_text((here/"SedScript.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names+["escapes"])+"end Checked\n")
    check_lean(dest,names+["escapes"])
    print(arch,len(hits),"script reader contracts")
    return hits
