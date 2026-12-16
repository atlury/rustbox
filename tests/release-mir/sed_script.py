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
    for ty, fields in (
        ("Parser", "opts cmds sites engines engine_map blocks labels jumps reads"),
        ("Script", "reads cmds sites engines quiet"), ("Site", "engine no_sub"),
        ("Cmd", "a1 a2 bang kind"), ("Jump", "cmd name"), ("Opts", "ere null_data"),
    ):
        check(table["script::"+ty] == [["named "+fields]], ty)
    check(table["regex::Regex"][0][0].split()[15] == "nsub", "capture count")
    check(table["script::Addr"] == [
        ["Null","0","unit"], ["Num","1","tuple 0"], ["NumMod","2","tuple 0 1"],
        ["Step","3","tuple 0"], ["StepMod","4","tuple 0"], ["Last","5","unit"],
        ["Regex","6","tuple 0"]], "address tags")
    check(table["script::Kind"][3:6] ==
          [[k,str(i),"tuple 0"] for i,k in enumerate(("B","T","TT"),3)], "branch tags")
    check(table["script::Rep"] == [["Lit","0","tuple 0"],["Group","1","tuple 0"]], "replacement")
    pending, hits = {}, {}
    for stem, suffix, labels, extra in (
        ("SedScript", "sed-script", "number terminator label bracket slash unescape script", ["escapes"]),
        ("SedAction", "sed-action", "engine address textLine replacement finish", ["escapedToken","interval"]),
    ):
        names = labels.split()
        for item in (here/(stem+".mir.in")).read_text().strip().split("\n\n"):
            name, rest = item.split(" ", 1)
            sig, expected = rest.split("\n", 1)
            check(name in names and sig not in pending, sig)
            names.remove(name)
            pending[sig] = name, expected
        check(not names, "missing "+stem)
        proofs = labels.split()+extra
        dest = out/(arch+"-"+suffix+".lean")
        dest.write_text((here/(stem+".lean.in")).read_text() +
                        "".join("#print axioms "+n+"\n" for n in proofs)+"end Checked\n")
        check_lean(dest,proofs)
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "sed_script", name
    check(not pending, "script coverage")
    print(arch,len(hits),"script contracts")
    return hits
