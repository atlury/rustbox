"""Follow login database and process lookup failures and the wipe diagnostic guard in release MIR."""
import re
from compose import require
from launch_path import group, project, verify


def guard(blocks, start):
    # Decode the exact five-instruction prefix in array order. Only model
    # JEQ, absolute word loads of nr/arg0, and the named ALLOW instruction.
    program = {}
    for pc in range(start,start+4):
        dest, *fields = re.fullmatch(
            rf"(_\d+) = ins\(const (\d+)_u16, const (\d+)_u8, const (\d+)_u8, const (\d+)_u32\) -> \[return: bb{pc+1}, unwind unreachable\];",
            blocks[pc][-1]).groups()
        program["move "+dest] = tuple(map(int,fields))
    array = blocks[start+7][0].split("[")[1].split("]")[0].split(", ")
    require(len(array),7)
    require("::extend::<[sock_filter; 7]>" in blocks[start+7][-1],True)

    def run(i, acc):
        if i==5:
            return "some "+acc
        if array[i]=="const sandbox::ALLOW":
            return "none"
        op,yes,no,k = program[array[i]]
        if op==32:
            return run(i+1,{0:"nr",16:"fd"}[k])
        require(op,21)
        return f"(if {acc} = {k} then {run(i+1+yes,acc)} else {run(i+1+no,acc)})"
    return run(0,"nr")


def validate(arch,files,out):
    files = [p for p in files if p.name.startswith("rustbox_sys-") or
             p.name.startswith("rustbox_primitives-") and "fn users(" in p.read_text()]
    code,hits = group(files,arch,"Platform",2,__name__,{"filter","login"}.__contains__)
    for title,name in (("ConsoleTools","records"),("SystemTools","hierarchy")):
        c,h = group(files,arch,title,1,__name__,lambda n:n==name)
        code.update(c)
        hits.update(h)
    start,write = (491,64) if arch=="aarch64" else (492,1)

    def extract(g):
        require(g["records"][11][0],"_17 = Gt(move _4, const 0_usize);")
        require(g["login"][5][0].startswith("switchInt(copy _2)"),True)
        tree = g["hierarchy"]
        require(tree[53][0],"_71 = discriminant(_64);")
        require(tree[50][0],"_0 = core::result::Result::<(), alloc::string::String>::Err(move _62);")
        require('"pstree: process not found"' in tree[55][-1],True)
        return dict(tree=project(tree,{53:"found"},{55:"diagnostic",50:"reject"},53,{54:"[.traverse]"}),
                    missing=project(g["login"],{3:("missing",2,1),5:"live"},{12:"absent",16:"reject"},3),
                    record=project(g["records"],{8:("eof",0,1),11:"partialRecord"},
                                   {13:"reject",14:"finish"},8,{15:"[.resume]"}),
                    guard=guard(g["filter"],start),write=str(write))

    verify(arch,out,"SessionErrors",code,hits,extract,"login",(
        ("login",5,"0: bb4","0: bb12","unavailable true false = [.reject]"),
        ("records",11,"otherwise: bb12","otherwise: bb14","input true true = [.reject]"),
        ("hierarchy",53,"0: bb55","0: bb54","tree false = [.diagnostic, .reject]"),
        ("filter",start+2,"2_u32","1_u32",f"guardWrite {write} 1 = some {write}"),
        ("filter",start+2,"1_u8","0_u8",f"guardWrite {write} 3 = some {write}"),
    ))
