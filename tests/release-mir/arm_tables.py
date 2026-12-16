"""Read register, mnemonic and prefetch selectors in the AArch64 formatter."""
from pathlib import Path
import re
import json
from abi import graph
from arm_fields import entries
from values import bodies, declarations, instructions, check_lean
from sys_calls import check

here = Path(__file__).parent
prefetch = {"prefetch_op": ("normalHint",18), "prefetch_op_sve": ("vectorHint",12),
            "rprfop_op": ("rangeHint",4)}


def hints(fn, text, body):
    name, count = prefetch[fn]
    labels = {}
    for i, const in re.findall(r"^"+fn+r"::\{constant#(\d+)\}: Operand = \{\n(.*?)^}", text, re.S|re.M):
        parts = [x.strip() for x in const.splitlines() if x.strip() and not x.strip().startswith(("StorageLive(", "StorageDead("))]
        m = re.fullmatch(r'_3 = const "([a-z0-9]+)";', parts[5])
        check(m and i not in labels and parts[4:] == [
            "bb0: {",m[0],"_2 = &(*_3);","ConstEvalCounter;",
            "_1 = SysToken::of(move _2) -> [return: bb1, unwind: bb2];","}",
            "bb1: {","_0 = Operand::SysOp(move _1);","return;","}",
            "bb2 (cleanup): {","resume;","}"], fn)
        labels[i] = m[1]
    check(set(labels) == set(map(str,range(count))),fn)
    blocks, seen = instructions(body), set()
    def emit(pc, env, path):
        check(pc not in path, fn)
        seen.add(pc)
        env = env.copy()
        for line in blocks[pc][:-1]:
            if m := re.fullmatch(r"(_\d+) = (BitAnd|Shr)\((?:move|copy) (_\d+), const (\d+)_(u32|i32)\);",line):
                op = "&&&" if m[2]=="BitAnd" else ">>>"
                check(m[1] not in env and (op=="&&&" or int(m[4])<32),line)
                env[m[1]] = f"({env[m[3]]} {op} {m[4]})"
            elif m := re.fullmatch(r"(_\d+) = copy (_\d+) as u64 \(IntToInt\);",line):
                check(m[1] not in env, line)
                env[m[1]] = env[m[2]]
            elif m := re.fullmatch(r"_0 = Operand::ImmUnsigned\(move (_\d+)\);",line):
                check("_0" not in env, line)
                env["_0"] = "Sum.inl "+env[m[1]]
            elif m := re.fullmatch(r"_0 = const decode::ldst::"+fn+r"::\{constant#(\d+)\};",line):
                check("_0" not in env, line)
                env["_0"] = 'Sum.inr "'+labels[m[1]]+'"'
            else:
                raise ValueError(line)
        end = blocks[pc][-1]
        def go(n):
            return emit(int(n),env,path|{pc})
        if end == "return;":
            return env["_0"]
        if m := re.fullmatch(r"goto -> bb(\d+);",end):
            return go(m[1])
        m = re.fullmatch(r"switchInt\(copy (_\d+)\) -> \[((?:\d+: bb\d+, )+)otherwise: bb(\d+)\];",end)
        check(m,end)
        tests = "".join(f"if {env[m[1]]} = {i} then ({go(n)}) else "
                        for i,n in re.findall(r"(\d+): bb(\d+)",m[2]))
        return tests+go(m[3])
    code = emit(0,{"_1":"x"},set())
    check(len(seen)==len(blocks),fn)
    return f"def {name}Mir (x : Nat) : Nat ⊕ String := {code}\n"


def validate(arch, files, out):
    path, = [p for p in files if p.name.startswith("fARM64-")]
    text = path.read_text()
    types = declarations(out/(arch+".types"))[path.stem]
    for ty, tag, entry in (("mnemonic::Mnemonic",5,"B"),("mnemonic::Mnemonic",1564,"Bc"),("operand::Operand",10,"Cond")):
        check(types[ty][tag] == [entry,str(tag),"tuple 0" if tag==10 else "unit"],ty)
    registers = types["register::Register"]
    check(registers[339]==["Zt0","339","unit"],"tile register")
    for i in range(160):
        check(registers[67+i]==["BHSDQ"[i//32]+str(i%32),str(67+i),"unit"],"vector register")
    for bank in "BHSDQ":
        check(entries(text,"BANK_"+bank,32) == [bank+str(i) for i in range(32)],bank)
    pats = ["pow2"]+["vl"+str(i) for i in (1,2,3,4,5,6,7,8,16,32,64,128,256)]
    body, = re.findall(r"^static PATS: \[&str; 14\] = \{\n(.*?)^}",text,re.M|re.S)
    check(instructions(body)==[['_0 = ['+', '.join('const "'+x+'"' for x in pats)+'];','return;']], "SVE patterns")
    pats_id, = re.findall(r"^(alloc[0-9]+) \(static: PATS, size: 224, align: 8\) \{", text, re.M)
    pending, hits = {}, {}
    for item in (here/"ArmTables.mir.in").read_text().strip().split("\n\n"):
        label, rest = item.split(" ",1)
        sig, expected = rest.split("\n",1)
        pending[sig] = label,expected.replace("PAT_ID",pats_id)
    code = ""
    for k, n in [("ld",4),("st",2)]:
        tables = [entries(text,"lsfe_"+k+"_code::"+t,n,"Mnemonic",5) for t in ("F","BF")]
        code += f"def {k}Names : List (List (List String)) := "+json.dumps(tables)+"\n"
    for pos,sig,body in bodies(text):
        fn = sig[3:].split("(")[0]
        if fn in prefetch:
            check(sig == f"fn {fn}(_1: u32) -> Operand {{",sig)
            label = prefetch[fn][0]
            code += hints(fn,text,body)
        elif sig in pending:
            label,expected = pending.pop(sig)
            check(graph(body)==expected,sig)
        else:
            continue
        hits[path.name,text.count("\n",0,pos)+1,sig] = "arm_tables",label
    names = [n for _,n in hits.values()]
    check(not pending and len(set(names))==len(names)==16,"ARM selectors")
    dest = out/(arch+"-arm-tables.lean")
    dest.write_text((here/"ArmTables.lean.in").read_text().replace("-- MIR",code)
                    +"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    print(arch,len(hits),"ARM table checks")
    return hits
