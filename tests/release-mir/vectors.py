"""A64 vector groups, wrapping register lists and SVE addressing operands."""
import re
from abi import capture, graph
from arm_fields import lean, table
from arm_gp import lean as gp
from sys_calls import check
from values import bodies, check_lean, here


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    expected, hits, params = {}, {}, {}
    for part in (here/"Vectors.mir.in").read_text().strip().split("\n\n"):
        for name, kind, size in [("vlist2","V",32), ("pred_pair","P",16)] if "PAIR" in part else [("","",0)]:
            head, code = (part.replace("PAIR",name).replace("KIND",kind)
                          .replace("MASK",str(size-1)).replace("CAP",str(size))).split("\n",1)
            expected[head] = code
    claims = ["valid","wrapped","fillSpec"]
    for pos, sig, body in bodies(text):
        if sig not in expected:
            continue
        name = sig.split("(")[0].split(" ")[1].split("::")[-1]
        fields = capture(expected.pop(sig), graph(body))
        check(fields is not None and not params.keys() & fields.keys(),sig)
        params.update(fields)
        hits[path.name,text.count("\n",0,pos)+1,sig] = "vectors",name
        claims.append(name)
    check(not expected and len(hits)==12,expected.keys())
    source = lean + gp + "".join(table(text,b,16 if b=="P" else 32) for b in "VZPBHSD")
    source += re.sub(r"@(\w+)@",lambda m: params.pop(m[1]),(here/"Vectors.lean.in").read_text())
    check(not params,params)
    proof = out/(arch+"-vectors.lean")
    proof.write_text(source + "".join(f"#print axioms {n}\n" for n in claims) + "end Checked\n")
    check_lean(proof,claims)
    print(arch,len(hits),"vector lists, groups, scalar selectors and SVE addresses")
    return hits
