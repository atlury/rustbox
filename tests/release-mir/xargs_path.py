"""Project xargs result handling, worker admission and shutdown from release MIR."""
import re
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify
from values import bodies, instructions


def extract(c):
    o,r,f,s,x = (c[n] for n in ("outcome","reap","finish","submit","xargs"))
    def number(g,pc):
        n, = re.findall(r"(\d+)_i32"," ".join(g[pc]))
        return n
    require(o[5][0],f"(*_4) = const {number(o,5)}_i32;")
    require("::None;" in o[7][0],True)
    require("status: const 0_i32" in x[134][1],True)
    require("::swap_remove(move _24, move _21)" in r[12][-1],True)
    require("::get_or_insert(move _11, move _9)" in f[6][-1],True)
    require("::unwrap_or(move _12, move _13)" in f[3][-1],True)
    require(c["fatal"],[["_4 = XargsRunner::finish(move _1, move _2) -> [return: bb1, unwind unreachable];"],
                        ["_0 = copy _3;","return;"]])
    for pc,flag in ((4,"true"),(15,"false"),(64,"false")):
        require("::reap_one(" in s[pc][-1] and f"const {flag})" in s[pc][-1],True)
    require("::reap_one(" in f[4][-1] and "const false)" in f[4][-1],True)
    require("::push(move _61, move _62)" in s[62][-1],True)
    require("::err(move _68)" in s[65][-1],True)
    require("Gt(move _10, const 0_usize)" in s[12][1],True)
    require("Ge(move _12, move _14)" in s[14][1],True)
    require(x[234][1:3],["_307 = Add(move _308, copy _300);","_303 = Gt(move _307, copy _162);"])
    require(x[259][1:3],["_328 = Add(move _329, copy _300);","_327 = Gt(move _328, copy _162);"])
    require(x[264][1],"_259 = Add(copy _259, copy _300);")
    terminator, = re.findall(r"_300 = Add\(move _301, const (\d+)_usize\);",x[232][0])
    require('_162 = core::option::Option::<usize>::unwrap_or(move _9,' in x[121][-1],True)
    require(x[134][2],"_172 = &_131;")
    require(x[135][-1].startswith("_170 = xargs_cmd_bytes(move _171)"),True)
    require(x[286][0],"_359 = Gt(copy _170, copy _162);")
    require("emit_stderr(" in x[287][-1] and x[288][0]=="_0 = const 1_i32;",True)
    require("::iter(move _1)" in c["bytes"][0][-1] and ">::map::<usize," in c["bytes"][1][-1]
            and ">::sum::<usize>(move _2)" in c["bytes"][2][-1],True)
    require("::len(move _2)" in c["length"][0][-1],True)
    baseNul, = re.findall(r"_0 = Add\(move _3, const (\d+)_usize\);",c["length"][1][0])
    def sites(name):
        return [pc for pc,b in enumerate(x) if "XargsRunner::"+name+"(" in b[-1]]
    calls = sites("submit")
    require(calls,[189,220,252,267,279,290])
    require(sites("finish"),[197,295])
    require(sites("finish_with_fatal"),[150,171,186,191,226,246,254,261,269,281,292])
    labels = {**dict.fromkeys(calls,"submit"),**dict.fromkeys(sites("finish"),"drain"),
              **dict.fromkeys(sites("finish_with_fatal"),"stop"),225:"report",287:"report",288:"stop"}
    transfers = []
    for pc in calls:
        if pc==220:  # malformed input takes precedence over the partial submission
            continue
        result = x[pc][-1].split()[0]
        local = x[pc+2][0].split()[0]
        require(x[pc+2][0],f"{local} = copy (({result} as Some).0: i32);")
        require("move "+local+")" in x[pc+2][-1],True)
        transfers.append(project(x,{pc+1:1},labels,pc+1,{pc+4:"[]"}))
    # Decode both the enum tag and the nested exit switch. An ordinary
    # failure writes the sticky status, whereas a fatal one returns Some.
    ends = {5:f"({number(o,5)},none)",7:"(prior,none)",
            16:f"(prior,some {number(o,16)})",26:f"(prior,some {number(o,26)})"}
    require(o[2][-1].startswith("switchInt(copy ((_3 as Exited).1: i32))"),True)
    def result(tag,code=1):
        return project(o,{0:tag,2:code},{},0,ends)
    zero,limit = re.findall(r"(\d+): bb",o[2][-1])
    return dict(
        exit=f"if n = {zero} then {result(3,int(zero))} else if n = {limit} then {result(3,int(limit))} else {result(3)}",
        signal=result(4),
        nul=terminator,
        size=project(x,{237:"over",238:"strict",240:"byCount",243:"byLine",249:"line",250:"over",
                        253:"fatal",259:"tooBig"},
                     {245:"report",246:"stop",252:"submit",254:"stop",260:"report",261:"stop"},
                     237,{263:"[.append]"}),
        launch=project(s,{79:("missing",2,0)},{},79,{i:number(s,i) for i in (80,81)}),
        joined=project(r,{1:"waitError",3:"available",11:"unknown",17:"fatal"},
                       {0:"wait",4:"clear",5:"idle",12:"remove",13:"error",16:"classify",
                        18:"stop",19:"pass",21:"error"}),
        finish=project(f,{2:"empty",5:"fatal"},{3:"done",4:"wait",6:"remember"},1,{9:"[.again]"}),
        poll=project(s,{2:"empty",5:"fatal",7:"ready"},{4:"poll",8:"stop"},1,{10:"[.again]",11:"[.pass]"}),
        capacity=project(s,{12:"limited",14:"full",16:"fatal",17:"ready"},
                         {15:"wait",18:"stop"},12,{20:"[.again]",23:"[.pass]"}),
        spawn=project(s,{58:"failed",63:("serial",1,0)},
                      {57:"spawn",62:"register",64:"wait",77:"report",82:"stop"},57),
        baseNul=baseNul,
        tail=project(x,{277:"items",280:"fatal",284:"ran",285:"skip",286:"over",291:"fatal"},labels,277),
        malformed=project(x,{216:"text",217:"items",218:"strict"},labels,213),
        edges="["+",".join(transfers)+"]")


def validate(arch,files,out):
    paths = [p for p in files if p.name.startswith("rustbox_primitives-") and "fn run_xargs_applet(" in p.read_text()]
    check_layouts(arch,out,("rustbox_sys",),{
        "primitives::timeout::TimeoutOutcome":
            "ExecFailed1 ForkFailed1 WaitFailed1 Exited:timed_out,code Signaled:timed_out,sig,coredump"})
    names = {"outcome","reap","finish","submit","xargs"}
    c,hits = group(paths,arch,"Predicates",len(names),__name__,names.__contains__)
    c["fatal"], = [instructions(b) for _,sig,b in bodies(paths[0].read_text()) if ">::finish_with_fatal(" in sig]
    for key,fn in (("bytes","xargs_cmd_bytes("),("length","xargs_cmd_bytes::{closure#0}(")):
        c[key], = [instructions(b) for _,sig,b in bodies(paths[0].read_text()) if sig.startswith("fn "+fn)]
    verify(arch,out,"Xargs",c,hits,extract,"outcome",(
        ("outcome",(5,0),"123_i32","0_i32","serial 0 [.exit 7,.exit 0] = (2,123)"),
        ("outcome",(16,0),"124_i32","123_i32","serial 0 [.exit 255,.exit 0] = (1,124)"),
        ("outcome",(26,0),"125_i32","124_i32","serial 0 [.signal] = (1,125)"),
        ("reap",17,"bb18","bb19","serial 0 [.signal,.exit 1] = (1,125)"),
        ("finish",5,"bb6","bb8","drain none 0 [.signal,.exit 255] = (2,125)"),
        ("submit",5,"bb8","bb7","poll false true false = [.poll,.stop]"),
        ("submit",14,"bb15","bb21","capacity true true true true = [.wait,.stop]"),
        ("submit",63,"bb64","bb67","spawn false true = [.spawn,.register,.wait]"),
        ("submit",79,"bb80","bb81","launchError true = 127"),
        ("xargs",(232,0),"1_usize","0_usize","admit 7 1 8 = false"),
        ("xargs",238,"bb239","bb249","sizeStep true true true false false false false = [.report,.stop]"),
        ("xargs",259,"bb260","bb263","sizeStep false false false false false false true = [.report,.stop]"),
        ("xargs",285,"bb295","bb286","tailJobs false false true false true = [.drain]"),
        ("xargs",286,"bb287","bb289","emptyJobs [4] 4 = [.report,.stop]"),
        ("xargs",286,"bb289","bb287","emptyJobs [4] 5 = [.submit,.drain]"),
        ("length",(1,0),"1_usize","0_usize","emptyJobs [4,0] 5 = [.report,.stop]"),
        ("xargs",268,"bb269","bb271","fatalEdges = List.replicate 5 [.stop]"),
    ))
