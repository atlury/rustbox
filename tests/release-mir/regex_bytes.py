"""Release contracts for byte-oriented regular expression parsers."""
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
        ("parse::P", "raw pos tok dialect icase newline nsub completed has_backref nodes opt_nullable"),
    ):
        check(table[ty] == [["named "+fields]], ty)
    tags = ("Char Alt BackRef Anchor WordDelim NotWordDelim Word NotWord Space NotSpace OpenSub "
            "CloseSub Star Plus Quest OpenDup CloseDup OpenBracket Period End BackSlash").split()
    check(table["parse::Tok"] == [[tag, str(i), "tuple 0" if i in (0,2,3) else "unit"]
                                  for i, tag in enumerate(tags)], "token tags")
    for i, val in enumerate(("core::option::Option::<u8>::Some(const 44_u8)", "Tok::CloseDup", "Tok::End")):
        _, block = text.split(f"::fetch_number::promoted[{i}]: &")
        code = block.split("bb0: {", 1)[1].split("\n}", 1)[0]
        check(" ".join(code.split()) == f"_1 = {val}; _0 = &_1; return; }}", val)
    pending, hits = {}, {}
    for item in (here/"RegexBytes.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "regex_bytes", name
    names = ["collating","decimal","branch","foldSet","invert","interval","bracket","oneByte"]
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "regex byte coverage")
    dest = out/(arch+"-regex-bytes.lean")
    dest.write_text((here/"RegexBytes.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"regex byte contracts")
    return hits
