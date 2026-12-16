"""Check fmt path selection and reconstruction against complete release graphs."""
from pathlib import Path
from abi import graph
from values import bodies, declarations, check_lean
from sys_calls import check

here = Path(__file__).parent


def validate(arch, files, out):
    tables = declarations(out/(arch+".types"))
    path, = [p for p in files if p.name.startswith("rustbox_primitives-") and "fmt::linebreak::LineBreak" in tables[p.stem]]
    table = tables[path.stem]
    for ty, fields in (
        ("linebreak::BreakArgs", "opts init_len indent indent_len uniform ostream"),
        ("linebreak::LineBreak", "prev linebreak break_before demerits prev_rat length fresh"),
        ("parasplit::WordInfo", "word word_start word_nchars before_tab after_tab sentence_start ends_punct new_line"),
    ):
        check(table["fmt::"+ty] == [["named "+fields]], ty)
    pending, hits = {}, {}
    for item in (here/"Linebreak.mir.in").read_text().strip().split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    text = path.read_text()
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n", 0, pos)+1, sig] = "linebreak", name
    names = ["spacing", "finalWord", "restart", "demerits", "backtrack", "bestPath"]
    check(not pending and sorted(n for _, n in hits.values()) == sorted(names), "fmt coverage")
    dest = out/(arch+"-linebreak.lean")
    dest.write_text((here/"Linebreak.lean.in").read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest, names)
    print(arch, len(hits), "fmt line break contracts")
    return hits
