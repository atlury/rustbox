"""File-operation contracts with typed constants, promoted bytes and exact argument order."""
from abi import graph, capture
from values import bodies, check_lean, here
from sys_calls import check
import re


def validate(arch,files,out):
    path, = [p for p in files if p.name.startswith("rustbox_sys-")]
    text = path.read_text()
    decl = (path.parent.parent/"declarations"/(path.stem+".rs")).read_text()
    check("struct Fd(c_int);" in " ".join(decl.split()),"descriptor")
    libc, = [p for p in files if p.name.startswith("libc-")]
    layout = (path.parent.parent/"declarations"/(libc.stem+".rs")).read_text()
    for ty,fields in [("statfs",{7:"f_fsid"}),("timeval",{0:"tv_sec",1:"tv_usec"}),("fsid_t",{0:"__val"})]:
        body, = re.findall(r"struct "+ty+r" \{([^}]*)\}",layout)
        names = re.findall(r"(\w+): ",body)
        check(all(names[i]==k for i,k in fields.items()),(ty,names))
        if ty=="fsid_t":
            check("__val: [c_int; 2]" in body,ty)
    expected, hits, params = {}, {}, {}
    claims = []
    for entry in (here/"SystemIO.mir.in").read_text().strip().split("\n\n"):
        head,code = entry.split("\n",1)
        claim,sig = head.split(" ",1)
        if claim not in claims:
            claims.append(claim)
        for owner in ("attributes","files") if "OWNER" in sig else ("",):
            expected[sig.replace("OWNER",owner)] = claim,code
    entries = list(bodies(text))
    for pos,sig,body in entries:
        key = re.sub(r"<impl at crates/rustbox-sys/src/[^>]+>::","",sig)
        key = re.sub(r"\{closure@[^}]+\}","C",key)
        if key not in expected:
            continue
        claim,code = expected.pop(key)
        raw = graph(body)
        if "EMPTY" in code:
            label, = re.findall(r"alloc_id: (alloc\d+), meta: 1",raw)
            data = re.findall("^"+label+r" \(size: 1, align: 1\) \{\n +([0-9a-f ]+)│ .*\n}",text,re.M)
            check({v.strip() for v in data}=={"00"},label)
            code = code.replace("EMPTY",label)
        if "CALLBACK" in code:
            prefix = sig.split("(")[0]+"::{closure#0}("
            (cb,b), = [(s,b) for _,s,b in entries if s.startswith(prefix)]
            marker, = re.findall(r"\{closure@[^}]+\}",cb)
            check(graph(b)=="return;",cb)
            code = code.replace("CALLBACK",marker)
        bindings = capture(code.replace("CHAR","u8" if arch=="aarch64" else "i8"),raw)
        check(bindings is not None and all(params.get(k,v)==v for k,v in bindings.items()),sig)
        params.update(bindings)
        hits[path.name,text.count("\n",0,pos)+1,sig] = "system_io",claim
    check(not expected and len(hits)==24,expected.keys())
    params["numbers"] = "31,30,119" if arch=="aarch64" else "252,251,144"
    lean = (here/"SystemIO.lean.in").read_text()
    proof = out/(arch+"-system-io.lean")
    proof.write_text(re.sub(r"@(\w+)@",lambda m: params.pop(m[1]),lean))
    check(not params,params)
    check_lean(proof,claims)
    print(arch,len(hits),"system I/O and scheduler operations")
    return hits
