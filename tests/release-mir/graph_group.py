"""Match complete graph groups, promoted constants and their named Lean claims."""
import re
from abi import graph
from values import bodies, check_lean, declarations
from pathlib import Path

here = Path(__file__).parent


def certify(arch, out, files, family, title, table, crates, count, names, x86=(), scope=None, x86_signatures=(), x86_constants=()):
    def check(ok, context):
        if not ok:
            raise ValueError(("unexpected MIR", family, context))

    pending, hits = {}, {}
    for item in (here/(title+".mir.in")).read_text().strip().split("\n\n"):
        head, expected = item.split("\n",1)
        crate, name, sig = head.split(" ",2)
        check((crate,sig) not in pending, sig)
        pending[crate,sig] = name, expected
    if x86 and arch == "x86_64":
        # Linux c_char changes the type of argv across targets.
        for crate, arm, x64 in x86_signatures:
            check((crate,x64) not in pending and pending[crate,arm][0] in x86, x64)
            pending[crate,x64] = pending.pop((crate,arm))
        variants = set(x86)
        for item in (here/(title+".x86_64.mir.in")).read_text().strip().split("\n\n"):
            head, expected = item.split("\n",1)
            crate, name, sig = head.split(" ",2)
            check(name in variants and pending[crate,sig][0] == name, sig)
            variants.remove(name)
            pending[crate,sig] = name, expected
        check(not variants, "missing x86 graph")
    constants = []
    for crate in crates:
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        for key, body in re.findall(r"^const ([^\n]+?::promoted\[\d+\]): [^\n]+ = \{\n(.*?)^\}", text, re.S|re.M):
            if scope is not None and key.split("::",1)[0] not in scope:
                continue
            constants.append(crate+" "+key+" "+graph(body).replace("\n"," "))
        for pos, sig, body in bodies(text):
            if (crate,sig) in pending:
                name, expected = pending.pop((crate,sig))
                actual = graph(body)
                if family == "operands" and name == "dd":
                    # Adding unrelated definitions renumbers this local static.
                    # Both uses must still name the same table checked by packed.py.
                    ids = re.findall(r"DefId\(0:(\d+) ~ rustbox_primitives\[[0-9a-f]+\]::ports::dd::ASCII_TO_EBCDIC\)",actual)
                    check(len(ids) == 2 and ids[0] == ids[1],sig)
                    expected = expected.replace("DefId(0:# ", "DefId(0:"+ids[0]+" ")
                check(actual == expected,sig)
                hits[path.name,text.count("\n",0,pos)+1,sig] = family, name
    expected = (here/(table+".in")).read_text().splitlines()
    if arch == "x86_64":
        for arm, x64 in x86_constants:
            check(expected.count(arm) == 1 and x64 not in expected, arm)
            expected[expected.index(arm)] = x64
    check(len(constants) == count and constants == expected, "constants")
    check(not pending and sorted(n for _,n in hits.values()) == sorted(names), "coverage")
    dest = out/(arch+"-"+family+".lean")
    dest.write_text((here/(title+".lean.in")).read_text() +
                    "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    dest.with_suffix(".claims").write_text("\n".join(names)+"\n")
    print(arch,len(hits),family,"contracts")
    return hits


def check_layouts(arch, out, crates, expected):
    layouts = {}
    for crate in crates:
        for key, table in declarations(out/(arch+".types")).items():
            if key.startswith(crate+"-"):
                for k in expected.keys() & table.keys():
                    if k in layouts:
                        raise ValueError(("ambiguous layout", k))
                    layouts[k] = table[k]
    for name, shape in expected.items():
        if isinstance(shape, list):
            tags = shape
        elif shape == "unit" or shape.startswith(("named ", "tuple ")):
            tags = [[shape]]
        else:
            tags = []
            for i, item in enumerate(shape.split()):
                # A trailing colon disambiguates a unit tag ending in a digit.
                tag, colon, fields = item.partition(":")
                kind = "named "+fields.replace(",", " ") if fields else "unit"
                if not colon and tag[-1].isdigit():
                    kind = "tuple "+" ".join(map(str, range(int(tag[-1]))))
                    tag = tag[:-1]
                tags.append([tag,str(i),kind])
        if layouts.get(name) != tags:
            raise ValueError(("unexpected layout", name))
