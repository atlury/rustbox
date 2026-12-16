"""Release contracts for regular expression capture selection."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean, declarations
from sys_calls import check

here = Path(__file__).parent


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("rustbox_sedes-")]
    text = path.read_text()
    table = declarations(out/(arch+".types"))[path.stem]
    for ty, fields in (
        ("compat::ParseConfig", "is_ere is_gnu_default is_perl dot_newline ignore_case utf8_mode"),
        ("compat::Parser", "pat pos cfg next_group closed_groups"),
        ("compat::CompiledRegex", "branches num_groups ignore_case literal_fast"),
        ("compat::MatchState", "pos caps"),
        ("compat::StateList", "items seen"),
    ):
        check(table[ty] == [["named "+fields]], ty)
    modes = ["GnuDefault", "PosixBasic", "PosixExtended", "Perl"]
    check(table["compat::RegexSyntax"] == [[m,str(i),"unit"] for i,m in enumerate(modes)], "syntax")
    check(table["compat::Node"][5] == ["Match","5","tuple 0"], "match tag")
    check(table["compat::CharMatcher"][0] == ["Literal","0","tuple 0"], "literal tag")
    _, block = text.split("const compile_regex_locale::promoted[0]: &LocaleKind = {")
    code = block.split("bb0: {", 1)[1].split("\n}", 1)[0]
    check(" ".join(code.split()) == "_1 = Utf8; _0 = &_1; return; }", "locale")
    pending, hits = {}, {}
    for item in (here/"Compat.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "compat", name
    names = ["compiler", "sequence", "longest", "has", "captures", "anchored", "backwards"]
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "capture selection coverage")
    dest = out/(arch+"-compat.lean")
    dest.write_text((here/"Compat.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"capture selection contracts")
    return hits
