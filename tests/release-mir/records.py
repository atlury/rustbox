"""Translate straight-line record constructors at the Linux platform boundary."""
from abi import graph
from values import bodies, instructions, check_lean, here
from sys_calls import check, unit
import re

# Policy per interface. Fields omitted here must retain the defaults in Spec.
rules = {
    "simple": ("X","inputs := some [], extra_io := some a1"),
    "confine": ("DRR","dirs := a1, proc_fds := a2, build_root := a3"),
    "for_removal": ("ID","inputs := some a1, lookup_dirs := a2, trees := true, extra_io := some .remove"),
    "for_listing": ("ITB","inputs := some a1, extra_io := some (.listing a2 a3)"),
    "for_wipe": ("ILB","inputs := some a1, extra_io := some (.wipe a2 a3)"),
    "for_pager": ("IF","inputs := some a1, extra_io := some (.terminal a2 true)"),
    "for_resize": ("IBBI","inputs := some a1, extra_io := some (.resize a2 a3 a4)"),
    "for_touch": ("AI","inputs := some a2, extra_io := some (.attrs a1)"),
    "for_entries": ("EI","inputs := some a2, extra_io := some (.entries a1)"),
    "for_split": ("NFB","dirs := [a1], extra_io := some (.pieces a2 a3)"),
    "for_rewrite": ("NRF","dirs := [a1], build_root := a2, temp := some a3"),
    "for_samples": ("I","inputs := some a1, extra_io := some .sample"),
    "generator_streams": ("IRT","inputs := some a1, build_root := a2, lookup_dirs := a2.toList, extra_io := a3.map Extra.audit"),
    "for_peer": ("F","inputs := some [], extra_io := some (.peer [a1,-1,-1,-1,-1,-1] true)"),
    "for_sessions": ("I","inputs := some a1, extra_io := some .sessions"),
    "for_relabel": ("NFF","dirs := [a1], temp := some a3, inputs := some [], extra_io := some (.relabel a2)"),
    "for_sort": ("IPRT","inputs := some a1, dirs := a3.toList, temp := a4, extra_io := a2.map scratch"),
    "for_metadata": ("DBT","inputs := some a1, lookup_dirs := a1, enumerate := a2, extra_io := a3.map Extra.audit"),
    "for_task_signal": ("NF","inputs := some [], lookup_dirs := [a1], enumerate := true, trees := true, extra_io := some (.signal a2)"),
    "for_proc_sample": ("N","inputs := some [], lookup_dirs := [a1], enumerate := true, trees := true, extra_io := some .sample"),
    "for_trees": ("ID","inputs := some a1, lookup_dirs := a2, enumerate := true, trees := true"),
}
types = {"X":("ExtraIo<'_>","Extra"),"D":("&[Fd]","List Nat"),"I":("&[&Fd]","List Nat"),
         "N":("&Fd","Nat"),"R":("Option<&Fd>","Option Nat"),"T":("Option<i32>","Option Int"),
         "A":("AttrOp","Nat"),"E":("EntryOp","Nat"),"F":("i32","Int"),"L":("&[i32]","List Int"),
         "B":("bool","Bool"),"P":("Option<&[Fd; 2]>","Option (Int × Int)")}
fields = "dirs proc_fds build_root temp inputs lookup_dirs enumerate extra_io trees".split()
variants = {"Remove":"remove","Sessions":"sessions","Process":"sample","Listing":"listing",
            "Terminal":"terminal","Attrs":"attrs","Entries":"entries","Pieces":"pieces",
            "Relabel":"relabel","TaskSignal":"signal","Resolver":"peer"}
extra = "ExtraIo::<'_>::"
spec = "SandboxSpec::<'_>"
empty = "const sandbox::"+spec+"::EMPTY"


def lower(name,blocks,arity,closure):
    env = {"_"+str(i):"a"+str(i) for i in range(1,arity+1)}
    def value(op):
        if op in ("const true","const false","const -1_i32"):
            return op[6:].split("_")[0]
        if re.fullmatch(r"const Option::<(?:&Fd|i32|&\[&Fd\])>::None",op):
            return "none"
        m = re.fullmatch(r"(?:move|copy) (_\d+)",op)
        check(m,op)
        return env[m[1]]
    def expression(rhs,call):
        if call:
            reg = "_6" if name=="for_metadata" else "_"+str(arity+1)
            if rhs==spec+"::apply(move "+reg+")":
                return env[reg]
            if rhs==spec+"::simple(move _2)" and name=="for_peer":
                return "(simple "+env["_2"]+")"
            if m:=re.fullmatch(r"core::slice::from_ref::<Fd>\(move (_\d+)\)",rhs):
                return "["+env[m[1]]+"]"
            if rhs==f"Option::<i32>::map::<ExtraIo<'_>, fn(i32) -> ExtraIo<'_> {{{extra}Audit}}>(move _3, {extra}Audit)":
                return "(a3.map Extra.audit)"
            if rhs==f"Option::<&[Fd; 2]>::map::<ExtraIo<'_>, {closure}>(move _2, const ZeroSized: {closure})":
                return "(a2.map scratch)"
            if m:=re.fullmatch(re.escape("Option::<&Fd>::map_or::<&[Fd], for<'a> fn(&'a Fd) -> &'a [Fd] {core::slice::from_ref::<Fd>}>(")
                               +r"((?:move|copy) _\d+), move (_\d+), core::slice::from_ref::<Fd>\)",rhs):
                check(env[m[2]]=="[]",rhs)
                return "("+value(m[1])+".toList)"
            raise ValueError(rhs)
        if rhs==empty:
            return "empty"
        if m:=re.fullmatch(r"move \((_[0-9]+)\.([057]): (.+)\)",rhs):
            check(env[m[1]]=="empty" and m[3]==("core::option::Option<sandbox::ExtraIo<'_>>" if m[2]=="7" else "&[Fd]"),rhs)
            return "none" if m[2]=="7" else "[]"
        if m:=re.fullmatch(r"Option::<(?:&\[&Fd\]|ExtraIo<'_>|i32)>::Some\((.+)\)",rhs):
            return "(some "+value(m[1])+")"
        if rhs.startswith(extra):
            data = rhs[len(extra):]
            for tag,keys in [("Wipe",["files","remove"]),("Resize",["write","entropy","reads"])]:
                if data.startswith(tag+" { "):
                    return "(."+tag.lower()+" "+" ".join(record(data,tag,keys))+")"
            m = re.fullmatch(r"(\w+)(?:\((.+)\))?",data)
            tag,args = m.groups()
            if tag=="Process":
                check(args=="const Access::Sleep",data)
                return ".sample"
            return "(."+variants[tag]+(" "+" ".join(map(value,args.split(", "))) if args else "")+")"
        if rhs.startswith(spec+" { "):
            return "⟨"+",".join(record(rhs,spec,fields))+"⟩"
        if rhs.startswith("[") and rhs.endswith("]"):
            return "["+",".join(map(value,rhs[1:-1].split(", ")))+"]"
        origin = spec+"::simple" if name=="simple" else name
        if rhs in (f"const sandbox::{origin}::promoted[0] as &[{elem}] (PointerCoercion(Unsize, Implicit))" for elem in ("Fd","&Fd")):
            return "[]"
        raise ValueError(rhs)
    def record(data,tag,keys):
        items=data[len(tag)+3:-2].split(", ")
        check(data.endswith(" }") and [v.partition(": ")[0] for v in items]==keys,data)
        return [value(v.partition(": ")[2]) for v in items]
    check(blocks and blocks[-1]==["return;"],name)
    tail = blocks[:-1]
    if name=="for_metadata":
        check(tail[:3]==[
            ["_5 = core::slice::<impl [Fd]>::iter(copy _1) -> [return: bb1, unwind unreachable];"],
            ["_4 = <core::slice::Iter<'_, Fd> as Iterator>::collect::<alloc::vec::Vec<&Fd>>(move _5) -> [return: bb2, unwind unreachable];"],
            ["_9 = &_4;","_8 = <alloc::vec::Vec<&Fd> as Deref>::deref(move _9) -> [return: bb3, unwind unreachable];"]]
            and tail[-1]==["drop(_4) -> [return: bb6, unwind unreachable];"],name)
        env["_8"]="a1"
        tail=tail[:-1]
    for i,block in enumerate(tail):
        if name=="for_metadata" and i<3:
            continue
        for j,row in enumerate(block):
            call = j==len(block)-1
            end = f" -> [return: bb{i+1}, unwind unreachable];" if call else ";"
            reg,_,rhs = row.partition(" = ")
            check(re.fullmatch(r"_\d+",reg) and reg not in env and row.endswith(end),row)
            result = i==len(tail)-1 and call
            check((reg=="_0")==result and rhs.startswith(spec+"::")==result,row)
            env[reg]=expression(rhs[:-len(end)],call)
    return env["_0"]


def validate(arch,files,out):
    path, = [p for p in files if p.name.startswith("rustbox_sys-")]
    text = path.read_text()
    normal = re.sub(r"sandbox::<impl at crates/rustbox-sys/src/sandbox.rs:[^>]+>::","",text)
    def const(key):
        body, = re.findall("^const "+re.escape(key)+r" = \{\n(.*?)^}",normal,re.M|re.S)
        return graph(body)
    check(const("EMPTY: SandboxSpec<'_>")== (here/"Empty.mir.in").read_text().strip(),"default record")
    for key in ("EMPTY::promoted[0]", "EMPTY::promoted[1]", "generator_streams::promoted[0]", "for_sort::promoted[0]",
                "simple::promoted[0]", "for_proc_sample::promoted[0]", "for_task_signal::promoted[0]", "for_relabel::promoted[0]"):
        elem = "Fd" if key.startswith(("EMPTY","generator","for_sort")) else "&Fd"
        check(const(f"{key}: &[{elem}; 0]")=="_1 = []; _0 = &_1; return;",key)
    items = list(bodies(text))
    (pos,sig,body), = [t for t in items if t[1].startswith("fn for_sort::{closure#0}(")]
    closure, = re.findall(r"\{closure@[^}]+\}",sig)
    check(graph(body)==("_4 = copy ((*_2)[0 of 1].0: i32); _5 = copy ((*_2)[1 of 2].0: i32); "
                        "_3 = [move _4, move _5]; _0 = ExtraIo::<'_>::Sort(move _3); return;"),sig)
    hits = {(path.name,text.count("\n",0,pos)+1,sig):("records","ordered")}
    claims = ["ordered"]
    lean = (here/"Records.lean.in").read_text()
    for pos,sig,body in items:
        name,_,rest = re.sub(r"^sandbox::(?:<impl at [^>]+>::)?","",sig[3:]).partition("(")
        if name not in rules:
            continue
        args,expected = rules[name]
        params = ", ".join(f"_{i}: {types[k][0]}" for i,k in enumerate(args,1))
        check(rest==f"{params}) -> {unit} {{",sig)
        actual = lower(name,instructions(body),len(args),closure)
        proof = "request_"+name
        inputs = " ".join(f"(a{i} : {types[k][1]})" for i,k in enumerate(args,1))
        lean+=f"\ntheorem {proof} {{R : Type}} (run : Spec → R) {inputs} :\n  run {actual} = run {{{expected}}} := by rfl\n#print axioms {proof}\n"
        hits[path.name,text.count("\n",0,pos)+1,sig] = "records",proof
        claims.append(proof)
    check(len(hits)==len(set(claims))==len(rules)+1,claims)
    dest = out/(arch+"-records.lean")
    dest.write_text(lean)
    check_lean(dest,claims)
    print(arch,len(hits),"platform request constructors")
    return hits
