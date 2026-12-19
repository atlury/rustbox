"""Relate MIR bounds and arithmetic assertions to their defining comparisons."""
import re
from collections import Counter
import subprocess
from compose import require
from flow import edges
from values import bodies, check_lean, instructions


def operand(s):
    return s.removeprefix("move ").removeprefix("copy ")


def lookup(code):
    pred = [[] for _ in code]
    for i,b in enumerate(code):
        for j in edges(b):
            pred[j].append(i)

    def find(place,pc,end):
        # Stop at the first definition on EACH incoming path, including
        # loop edges. A merge is acceptable only for a single producer.
        todo,seen,found,written = [(pc,end)],set(),set(),set()
        while todo:
            i,k = todo.pop()
            if (i,k) in seen:
                continue
            seen.add((i,k))
            for j in reversed(range(k)):
                dst,_,rhs = code[i][j].partition(" = ")
                if dst == place:
                    found.add((i,j,rhs))
                    break
                if rhs:
                    written.add(dst)
            else:
                if not i:
                    raise ValueError(("no producer",place))
                todo.extend((p,len(code[p])) for p in pred[i])
        (i,j,rhs), = found
        require(written.isdisjoint(re.findall(r"\b_\d+\b",rhs)),True)
        return i,j,rhs
    return find


def division(code,find,i):
    # Sometimes the optimizer reuses both the comparison and the remainder.
    j, = edges(code[i])
    seen,written = set(),set()
    while j not in seen:
        seen.add(j)
        for k,op in enumerate(code[j]):
            if " = Div(" in op or " = Rem(" in op:
                require(written.isdisjoint(re.findall(r"\b_\d+\b",op.split(" = ",1)[1])),True)
                return op
            if op.startswith("switchInt("):
                slot, = re.match(r"switchInt\(copy (_\d+)\)",op).groups()
                _,_,rhs = find(slot,j,k)
                return slot+" = "+rhs
            written.add(op.partition(" = ")[0])
        j, = edges(code[j])
    raise ValueError("cyclic arithmetic path")


def rule(code,find,i):
    block = code[i]
    negate,slot,msg,args = re.fullmatch(
        r'assert\((!?)(?:move|copy) (_\d+), "([^"]+)", (.+)\) -> \[success: bb\d+, unwind unreachable\];',
        block[-1]).groups()
    pc,k,rhs = find(slot,i,len(block)-1)
    a,b = map(operand,args.split(", ",1)) if ", " in args else (operand(args),None)
    if msg.startswith("index out of bounds"):
        op,x,y = re.fullmatch(r"(Lt|Le)\((.+?), (.+)\);",rhs).groups()
        require((operand(x),operand(y)),(b,a))
        kind,expr = "bounds","decide (index "+("<" if op=="Lt" else "≤")+" size)"
    else:
        operation = division(code,find,i)
        op,left,right = re.fullmatch(r".+ = (Div|Rem)\((.+?), (.+)\);",operation).groups()
        require((op,operand(left)),("Rem" if "remainder" in msg else "Div",a))
        if msg.endswith("zero"):
            divisor,zero = re.fullmatch(r"Eq\((.+), const (\d+)_[ui](?:8|16|32|64|128|size)\);",rhs).groups()
            require(operand(divisor),operand(right))
            kind,expr = "nonzero",f"decide (divisor = {zero})"
        else:
            require(operand(right),b)
            u,v = map(operand,re.fullmatch(r"BitAnd\((.+), (.+)\);",rhs).groups())
            d,minus,bits = re.fullmatch(r"Eq\((.+), const (-?\d+)_i(32|64)\);",find(u,pc,k)[2]).groups()
            n,limit = re.fullmatch(r"Eq\((.+), const i(32|64)::MIN\);",find(v,pc,k)[2]).groups()
            require((operand(n),operand(d),limit),(a,b,bits))
            kind = "signed"+bits
            expr = f"(decide (divisor = {minus}) && decide (n = -{1<<(int(limit)-1)}))"
    return pc,kind,("!" if negate else "")+"("+expr+")"


def theorem(kind,expr):
    if kind=="bounds":
        args,goal = "(index size : Nat)", "∃ tail, size = index + 1 + tail"
    elif kind=="nonzero":
        args,goal = "(divisor : Int)", "divisor < 0 ∨ 0 < divisor"
    else:
        half = 2**(int(kind[6:])-1)
        args = f"(n divisor : Int) (lo : -{half} ≤ n) (hi : n < {half})"
        goal = f"divisor = -1 → -{half} ≤ -n ∧ -n < {half}"
    proof = """simp
  constructor
  · intro h
    exact ⟨size-index-1, by omega⟩
  · rintro ⟨tail,h⟩
    omega""" if kind=="bounds" else "simp <;> omega"
    return f"theorem {kind} {args} : {expr} = true ↔ ({goal}) := by\n  {proof}\n"


def changed(code,i,pc,name):
    trial = [b.copy() for b in code]
    if name=="bounds":
        trial[pc] = [op.replace(" = Lt("," = Le(") for op in trial[pc]]
        args = "let index : Nat := 1; let size : Nat := 1;"
    elif name=="nonzero":
        trial[pc] = [op.replace(", const 0_",", const 1_") for op in trial[pc]]
        args = "let divisor : Int := 0;"
    else:
        trial[i][-1] = trial[i][-1].replace("assert(!","assert(")
        args = f"let divisor : Int := -1; let n : Int := -{2**(int(name[6:])-1)};"
    expr = rule(trial,lookup(trial),i)[2]
    return f"example : ({args} {expr}) = false := by decide +kernel"


def validate(arch,files,out):
    proofs,counts = {},Counter()
    long = total = 0
    mutants = []
    with (out/(arch+"-assertions.tsv")).open("w") as log:
        print("mir","line","block","producer","theorem",sep="\t",file=log)
        for path in files:
            text = path.read_text()
            prev,line = 0,1
            for pos,_,body in bodies(text):
                if "assert(" not in body:
                    continue
                code = instructions(body)
                find = lookup(code)
                line += text.count("\n",prev,pos)
                prev = pos
                for i,b in enumerate(code):
                    if not b[-1].startswith("assert("):
                        continue
                    pc,name,expr = rule(code,find,i)
                    if name not in proofs:
                        mutants.append(changed(code,i,pc,name))
                    require(proofs.setdefault(name,expr),expr)
                    print(path.name,line,i,pc,name,sep="\t",file=log)
                    counts[name]+=1
                    long += pc!=i
                    total += 1
    dest = out/(arch+"-assertions.lean")
    dest.write_text("import Std\nnamespace Checked\n"+"".join(theorem(k,v) for k,v in proofs.items())+
                    "".join("#print axioms "+k+"\n" for k in proofs)+"end Checked\n")
    check_lean(dest,proofs)
    require(counts,Counter(bounds=3832 if arch=="aarch64" else 3825,nonzero=153,signed32=3,signed64=10))
    bad = out/(arch+"-assertions-negative.lean")
    bad.write_text("import Std\n"+"\n".join(mutants)+"\n")
    run = subprocess.run(["lean",str(bad)],text=True,capture_output=True,timeout=60)
    bad.with_suffix(".log").write_text(run.stdout+run.stderr)
    lines = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.",run.stdout)
    require((run.returncode,run.stderr,run.stdout.count("error:"),lines),(1,"",4,["2","3","4","5"]))
    print(arch,total,"assertions,",long,"cross-block definitions, four altered assertions rejected",counts)
