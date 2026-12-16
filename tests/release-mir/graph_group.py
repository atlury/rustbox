"""Match complete graph groups, promoted constants and their named Lean claims."""
import re
from abi import graph
from values import bodies, check_lean
from pathlib import Path

here = Path(__file__).parent


def certify(arch, out, files, family, title, table, crates, count, names):
    def check(ok, context):
        if not ok:
            raise ValueError(("unexpected MIR", family, context))

    pending, hits = {}, {}
    for item in (here/(title+".mir.in")).read_text().strip().split("\n\n"):
        head, expected = item.split("\n",1)
        crate, name, sig = head.split(" ",2)
        pending[crate,sig] = name, expected
    constants = []
    for crate in crates:
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        for key, body in re.findall(r"^const (\S*?::promoted\[\d+\]): [^\n]+ = \{\n(.*?)^\}", text, re.S|re.M):
            constants.append(crate+" "+key+" "+graph(body).replace("\n"," "))
        for pos, sig, body in bodies(text):
            if (crate,sig) in pending:
                name, expected = pending.pop((crate,sig))
                check(graph(body) == expected,sig)
                hits[path.name,text.count("\n",0,pos)+1,sig] = family, name
    check(len(constants) == count and constants == (here/(table+".in")).read_text().splitlines(), "constants")
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "coverage")
    dest = out/(arch+"-"+family+".lean")
    dest.write_text((here/(title+".lean.in")).read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),family,"contracts")
    return hits
