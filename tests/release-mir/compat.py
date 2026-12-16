"""Release contracts for regular expression syntax and capture selection."""
from pathlib import Path
from abi import graph
from values import bodies, check_lean, declarations
from sys_calls import check

here = Path(__file__).parent


def operators(text):
    byte = "_4 = const {}_u8; _3 = &_4; _2 = &(*_3); _1 = core::option::Option::<&u8>::Some(move _2)"
    esc = (r'_4 = const b"\\{}"; _3 = &(*_4); _2 = move _3 as &[u8] (PointerCoercion(Unsize, Implicit)); '
           '_1 = core::option::Option::<&[u8]>::Some(move _2)')
    val = "_1 = core::option::Option::<u8>::Some(const {}_u8)"
    comma = "Tok::Char(const 44_u8)"
    stop = ["CloseSub","End","Alt"]
    tokens = {
        "parse_branches": [esc.format("|"),byte.format(124)],
        "parse_seq": [byte.format(125),byte.format(44),esc.format("{"),val.format(123),val.format(42),
                      *[byte.format(41)]*4,esc.format(")")],
        "parse_seq::{closure#3}": [byte.format(63)],
        "bracket_elem": ['const b"lower"','const b"upper"',
                         "core::ops::RangeInclusive::<u8>::new(const 4_u8, const 6_u8) -> [return: bb1, unwind unreachable]"],
        "parse_branch": stop,
        "parse_dup_op": ["End","CloseDup",comma,"CloseDup",comma,"Quest","Plus","OpenDup"],
        "parse_expression": ["WordDelim","OpenDup","Dialect::Awk","Dialect::Basic"],
        "parse_reg_exp": stop+["Alt"],
        "parse_sub_exp": ["CloseSub"]*2,
        "peek": ["Dialect::Basic",byte.format(125),"Dialect::Awk","const 44_u8","Dialect::Awk","Dialect::Basic"],
        "parse_as": ["End"],
    }
    for fn, values in tokens.items():
        for i, value in enumerate(values):
            key = f"{fn}::promoted[{i}]: &"
            _, rest = text.split(key)
            if value.isalpha():
                value = "Tok::"+value
            if not value.startswith("_"):
                value = "_1 = "+value
            code = graph(rest.split("\n",1)[1].split("\n}",1)[0]+"\n").replace("\n"," ")
            check(code == value+"; _0 = &_1; return;", (key,code,value))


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
        ("parse::P", "raw pos tok dialect icase newline nsub completed has_backref nodes opt_nullable"),
        ("parse::Parsed", "ast nsub has_backref nullable_loop nodes shape"),
    ):
        check(table[ty] == [["named "+fields]], ty)
    modes = ["GnuDefault", "PosixBasic", "PosixExtended", "Perl"]
    check(table["compat::RegexSyntax"] == [[m,str(i),"unit"] for i,m in enumerate(modes)], "syntax")
    operators(text)
    for ty, entries in (
        ("parse::Dialect", "Basic Extended Awk"),
        ("compat::CharMatcher", "Literal:1 LiteralIcase:1 Utf8Literal:1 Any:dot_newline AnyUtf8:dot_newline "
                                "Class:negated,bitmap Utf8Class:negated,bitmap,chars,ranges"),
        ("compat::Node", "AnchorStart AnchorEnd WordBoundary:want_boundary WordStart WordEnd Match:1 "
                         "Group:id,branches Lookahead:positive,branches Lookbehind:positive,branches "
                         "Backref:1 Repeat:atom,min,max,lazy"),
    ):
        variants = []
        for i, item in enumerate(entries.split()):
            name, _, fields = item.partition(":")
            kind = "unit" if not fields else "tuple 0" if fields == "1" else "named "+fields.replace(","," ")
            variants.append([name,str(i),kind])
        check(table[ty] == variants, ty)
    _, block = text.split("const compile_regex_locale::promoted[0]: &LocaleKind = {")
    code = block.split("bb0: {", 1)[1].split("\n}", 1)[0]
    check(" ".join(code.split()) == "_1 = Utf8; _0 = &_1; return; }", "locale")
    pending, hits = {}, {}
    graphs = "\n\n".join((here/(key+".mir.in")).read_text().strip() for key in ("Compat","Dialects"))
    for item in graphs.split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "compat", name
    names = ["compiler", "sequence", "longest", "has", "captures", "anchored", "backwards"]
    dialects = ["character","compatClass","alternatives","reference","lazyToken","states","repeatPath","peek",
                "expression","concatenate","atom","group","duplicate","element","bracketSet","parse"]
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names+dialects), "regex syntax coverage")
    for key, group in (("Compat",names),("Dialects",dialects)):
        dest = out/(arch+"-"+key.lower()+".lean")
        dest.write_text((here/(key+".lean.in")).read_text() +
                        "".join("#print axioms "+n+"\n" for n in group)+"end Checked\n")
        check_lean(dest,group)
    print(arch,len(hits),"regex syntax and capture contracts")
    return hits
