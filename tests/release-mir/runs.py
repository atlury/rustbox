"""Release contracts for sed chains, costs, skips and wakeups."""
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
        ("runs::Member", "pc site engine class w"),
        ("runs::Rec", "miss hit tries cc ca wait backoff"),
        ("runs::Block", "r u ua n owed unions"),
        ("runs::Chain", "members enters has_t end_pc levels"),
        ("runs::Watch", "x chain level start end"),
        ("runs::Runs", "at on chains watched watching hint armed len clock out due flip regs"),
        ("script::Cmd", "a1 a2 bang kind"),
        ("script::Site", "engine no_sub"),
        ("script::Subst", "site rep max_id global print numb"),
        ("script::Script", "reads cmds sites engines quiet"),
    ):
        check(table[ty] == [["named "+fields]], ty)
    check(table["runs::W"] == [["Member","0","tuple 0 1"], ["Pass","1","unit"],
                               ["PassT","2","unit"], ["Stop","3","unit"]], "run action")
    check(table["script::Addr"][6] == ["Regex","6","tuple 0"], "address tag")
    for i,tag in ((0,"Block"), (1,"EndBlock"), (2,"Label"), (4,"T"), (25,"S")):
        check(table["script::Kind"][i] == [tag,str(i),"unit" if i in (1,2) else "tuple 0"], tag)
    pending, hits = {}, {}
    graphs = "\n\n".join((here/(key+".mir.in")).read_text().strip() for key in ("Runs","RunChains"))
    for item in graphs.split("\n\n"):
        name, rest = item.split(" ", 1)
        sig, expected = rest.split("\n", 1)
        pending[sig] = name, expected
    for pos, sig, body in bodies(text):
        if sig in pending:
            name, expected = pending.pop(sig)
            check(graph(body) == expected, sig)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "runs", name
    names = ["cost","note","weigh","classify","argClass","kind","wake","hit"]
    groups = [("Runs","runs",names), ("RunChains","run-chains",["create","enter"])]
    expected = [n for _,_,group in groups for n in group]
    check(not pending and sorted(n for _,n in hits.values()) == sorted(expected), "sed run coverage")
    for source, suffix, group in groups:
        dest = out/(arch+"-"+suffix+".lean")
        dest.write_text((here/(source+".lean.in")).read_text() +
                        "".join("#print axioms "+n+"\n" for n in group)+"end Checked\n")
        check_lean(dest,group)
    print(arch,len(hits),"sed run contracts")
    return hits
