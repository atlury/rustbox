"""Check explicit MIR operand availability at every reachable normal block."""
from collections import Counter
import csv
from hashlib import sha256
import os
import re
import subprocess
from tempfile import TemporaryDirectory
from pathlib import Path
from compose import require
from flow import edges
from values import bodies, here, instructions


def builds(arch, files, out, tmp):
    # Obtain layouts from the same compiler, keeping unstable flags out of the
    # release under test. Compare bodies with multiplicity, ignoring Cargo hashes.
    target = arch+"-unknown-linux-musl"
    logs = out/(arch+".sizes")
    with logs.open("w") as log:
        subprocess.run(["make","release","TARGET="+target,"TARGET_DIR="+tmp],
            env=dict(os.environ,RUSTC_BOOTSTRAP="1",RUSTC_WRAPPER=str(here.parent/"archive-codecs/strict.py"),
                     RUSTFLAGS="-C force-unwind-tables=no --emit=mir -Zprint-type-sizes -Zvalidate-mir=yes"),
            check=True,stdout=log,stderr=subprocess.STDOUT)
    build = Path(tmp)/target/"release"
    def hashes(paths):
        return Counter((p.stem.split("-")[0],sha256((sig+"\n"+body).encode()).digest())
                       for p in paths for _,sig,body in bodies(p.read_text()))
    require(hashes(files)==hashes((build/"deps").glob("*.mir")),True)
    bins = [p for p in files[0].parent.parent.iterdir() if p.is_file() and not p.suffix and not p.name.startswith(".")]
    require(len(bins),14)
    for p in bins:
        require(p.read_bytes()==(build/p.name).read_bytes(),True)
    sizes = logs.read_text()
    zero = set(re.findall(r'^print-type-size type: `(.*?)`: 0 bytes,',sizes,re.M))
    return zero - set(re.findall(r'^print-type-size type: `(.*?)`: [1-9]',sizes,re.M))


guard = re.compile(r'switchInt\(copy _(\d+)\) -> \[0: bb\d+, otherwise: bb\d+\];')
local = re.compile(r'\b_(\d+)\b')
boolean = re.compile(r'_(\d+) = const (true|false);')


def actions(op, flags):
    if op.startswith("Storage"):
        i, = local.findall(op)
        yield 6*int(i)+2
        return
    if m := boolean.fullmatch(op):
        i = int(m[1])
        if i in flags:
            yield 6*i+4+(m[2]=="true")
            return
    dst,_,rhs = op.partition(" = ")
    store = local.fullmatch(dst)
    if not store:
        rhs = op
    for m in local.finditer(rhs):
        consume = rhs[:m.start()].endswith(("move ","drop(")) and not rhs[m.end():].startswith(("[","."))
        yield 6*int(m[1])+consume
    if store:
        yield 6*int(store[1])+3


def extract(sig, body, mode, zero):
    params = list(map(int,re.findall(r'(?:\(|, )_(\d+): ',sig)))
    require(params,list(range(1,len(params)+1)))
    initial = sum(1<<i for i in params)
    code = instructions(body,storage=True)
    if not code:
        raise ValueError(sig)
    # Only direct literal stores and exact two-way switches may refine a
    # Boolean. Other predicates keep every target, regardless of feasibility.
    tested,assigned,other = set(),set(),set(params)
    for b in code:
        b[:] = [re.sub(r'"(?:[^"\\]|\\.)*"','""',op) for op in b if not op.startswith("// DBG:")]
        for op in b:
            if m := guard.fullmatch(op):
                tested.add(int(m[1]))
            elif m := boolean.fullmatch(op):
                assigned.add(int(m[1]))
            else:
                other.update(map(int,local.findall(op)))
    flags = (tested & assigned) - other
    defs = set(re.findall(r"^ +_(\d+) = ",body,re.M))
    for i,t in re.findall(r'let (?:mut )?_(\d+): (.*?);\n',body):
        if i=="0" or i in defs:
            continue
        if t=="[u8; 0]" or (t in zero and (t.startswith("{closure@") or t=="rustbox_sys::paths::Paths")):
            initial |= 1<<int(i)
    graph = []
    for b in code:
        m = guard.fullmatch(b[-1])
        test = int(m[1]) if m and int(m[1]) in flags else 0
        ops = [a for op in b for a in actions(op,flags)]
        if b[-1]=="return;" and mode=="value":
            ops.append(0)
        graph.append((test,edges(b),ops))
    return initial,graph,len(flags),bin(initial).count("1")-len(params)


def certify(initial, graph):
    facts = [{} for _ in graph]
    facts[0][0] = initial
    todo = [(0,0)]
    while todo:
        pc,flags = todo.pop()
        live = facts[pc][flags]
        test,targets,ops = graph[pc]
        for op in ops:
            i,k = divmod(op,6)
            if k in (1,2):
                live &= ~(1<<i)
            elif k>=3:
                live |= 1<<i
                if k>=4:
                    flags = (flags & ~(1<<i)) | ((k-4)<<i)
        if test:
            targets = [targets[(flags>>test)&1]]
        for j in targets:
            common = facts[j].get(flags,live) & live
            if common != facts[j].get(flags):
                facts[j][flags] = common
                todo.append((j,flags))
    return facts


def encode(initial,graph,facts):
    def numbers(xs):
        return " ".join(map(str,xs))
    return str(initial)+";"+";".join(",".join((numbers([test,*js]),numbers(ops),
           numbers(n for pair in table.items() for n in pair)))
           for (test,js,ops),table in zip(graph,facts))


def mutate(initial,graph,facts):
    # Recompute the entire certificate so the verdict cannot come from stale
    # facts. Invalidate a slot immediately before an actual reachable use.
    for pc,(test,js,ops) in enumerate(graph):
        if facts[pc]:
            for j,op in enumerate(ops):
                if op%6<2:
                    changed = graph.copy()
                    changed[pc] = test,js,[*ops[:j],6*(op//6)+2,*ops[j:]]
                    return changed,pc,j,op//6
    # A bare unit return has no operand. Add a read of the unwritten _0.
    require(graph,[(0,[],[])])
    return [(0,[],[0])],0,0,0


def rows(path):
    with path.open() as f:
        yield from csv.DictReader(f,delimiter="\t",quoting=csv.QUOTE_NONE)


def validate(arch,files,out):
    def path(name):
        return out/(arch+name)
    # A Cargo cache hit omits the layout output. Always collect it afresh.
    with TemporaryDirectory(dir=out) as tmp:
        zero = builds(arch,files,out,tmp)
    groups = {(f.stem[len(arch)+1:],claim) for f in out.glob(arch+"-*.claims")
              for claim in f.read_text().splitlines()}
    def key(row):
        return row["mir"],int(row["line"])
    init = {key(row) for row in rows(path("-init-paths.tsv"))}
    tries = {key(row) for row in rows(path("-residual.tsv"))}
    table = rows(path(".tsv"))
    flow = rows(path("-flow.tsv"))
    data,bad = path("-locals.graphs"),path("-locals-negative.graphs")
    count = guarded = elided = mutations = bare = 0
    covered = set()
    with data.open("w") as graphs, bad.open("w") as wrong, path("-locals.tsv").open("w") as log:
        print("mir","line","family","claim","blocks","contexts","flags","elided","reads","consumes",
              "init_path","try_path","mutation","block","operation","local",sep="\t",file=log)
        for f in files:
            text = f.read_text()
            line,prev = 1,0
            for pos,sig,body in bodies(text):
                line += text.count("\n",prev,pos)
                prev = pos
                row,control = next(table),next(flow)
                k = f.name,line
                require((key(row),key(control),row["signature"]),(k,k,sig))
                initial,g,n,z = extract(sig,body,control["result_mode"],zero)
                require(len(g),int(control["blocks"]))
                facts = certify(initial,g)
                print(encode(initial,g,facts),file=graphs)
                claim = row["family"],row["certificate"]
                uses = Counter(op%6 for _,_,ops in g for op in ops)
                witness = ("",)*4
                if claim in groups:
                    require(claim not in covered,True)
                    covered.add(claim)
                    if k not in init and k not in tries:
                        changed,pc,j,slot = mutate(initial,g,facts)
                        if not uses[0]+uses[1]:
                            require((control["result_mode"],instructions(body)),("unit",[["return;"]]))
                            bare += 1
                        print(encode(initial,changed,certify(initial,changed)),file=wrong)
                        witness = mutations,pc,j,slot
                        mutations += 1
                print(*k,*claim,len(g),sum(map(len,facts)),n,z,uses[0],uses[1],
                      int(k in init),int(k in tries),*witness,sep="\t",file=log)
                count += 1
                guarded += n
                elided += z
    require((next(table,None),next(flow,None),covered==groups),(None,None,True))
    require((count,len(groups),len(init),len(tries),mutations,bare,elided),(14345,3339,325,1820,1775,4,118))
    for src,mode,total in [(data,"pass",count),(bad,"reject",mutations)]:
        result = subprocess.run(["lean","--run",str(here/"Availability.lean"),str(src),mode],
                                text=True,capture_output=True,timeout=180)
        require((result.returncode,result.stderr,result.stdout.splitlines()),
                (0,"",["'Availability.available' depends on axioms: [propext, Classical.choice, Quot.sound]",
                        f"{total} graphs {mode}"]))
    print(arch,count,"operand checks,",guarded,"Boolean flags,",mutations,"mutations rejected including",
          bare,"bare returns")
