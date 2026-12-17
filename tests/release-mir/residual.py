"""Trace normal cleanup after each compiled Rust error conversion."""
from collections import Counter
import re
import subprocess
from compose import require
from flow import edges, order
from values import bodies, here, instructions


def conversion(block):
    call = block[-1]
    if not call.startswith("_0 = <") or " as FromResidual<" not in call:
        raise ValueError(call)
    arg = call.split("::from_residual(")[1].rsplit(") -> ",1)[0]
    if re.fullmatch(r"const (core::option::)?Option::<Infallible>::None",arg):
        return "none"
    if re.fullmatch(r"const (core::result::)?Result::<Infallible, .+>::Err\(.+\)",arg):
        return "constant"
    local, = re.fullmatch(r"move (_\d+)",arg).groups()
    if not re.fullmatch(local+r" = (move|copy) \(\(_\d+ as Break\)\.0: .+\);",block[-2]):
        raise ValueError(block)
    return "payload"


def cleanup(code, roots):
    # Take the union across shared drop paths. No branch pruning, including
    # compiler-inserted discriminant defaults ending in unreachable.
    todo, graph = list(roots), {}
    while todo:
        i = todo.pop()
        if i in graph:
            continue
        graph[i] = edges(code[i])
        todo.extend(graph[i])
    index = {pc:j for j,pc in enumerate(graph)}
    rows = [[index[n] for n in js] for js in graph.values()]
    blocks = [code[i] for i in graph]
    ranks, _ = order(rows)
    encoded = []
    for j,(block,targets) in enumerate(zip(blocks,rows)):
        term = block[-1]
        if not (term in ("return;","unreachable;") or term.startswith(("goto ","switchInt(","drop("))
                or re.fullmatch(r"_\d+ = <.+ as Drop>::drop\(.+\) -> \[return: bb\d+, unwind unreachable\];",term)):
            raise ValueError(("unexpected call after residual",term))
        dirty = any(re.search(r"\b_0\b",op) for op in block)
        encoded.append(" ".join(map(str,(ranks[j],int(dirty),*targets))))
    return index, ";".join(encoded)


def validate(arch, files, out):
    data = out/(arch+"-cleanup.graphs")
    bad = out/(arch+"-cleanup-negative.graphs")
    count, stats = 0, Counter()
    with data.open("w") as graphs, (out/(arch+"-residual.tsv")).open("w") as log:
        print("mir","line","block","kind","graph","entry",sep="\t",file=log)
        for path in files:
            text = path.read_text()
            line,previous = 1,0
            for pos,_,body in bodies(text):
                if "::from_residual(" not in body:
                    continue
                code = instructions(body)
                sites = {}
                for pc,b in enumerate(code):
                    if "::from_residual(" in b[-1]:
                        entry, = edges(b)
                        sites[pc] = (conversion(b),entry)
                require(len(sites),body.count("::from_residual("))
                line += text.count("\n",previous,pos)
                previous = pos
                index, payload = cleanup(code,[i for _,i in sites.values()])
                if count == 0:
                    # Overwrite a real result after conversion, before returning.
                    mutated = code.copy()
                    end = next(i for i in index if code[i][-1] == "return;")
                    mutated[end] = ["_0 = move _1;", *code[end]]
                    bad.write_text(cleanup(mutated,[i for _,i in sites.values()])[1]+"\n")
                print(payload,file=graphs)
                for pc,(kind,i) in sites.items():
                    stats[kind] += 1
                    print(path.name,line,pc,kind,count,index[i],sep="\t",file=log)
                count += 1
    payloads = {'aarch64':6586, 'x86_64':6584}[arch]
    require((count,stats),(1808,Counter(payload=payloads,constant=200,none=606)))
    command = ["lean","--run",str(here/"Residual.lean")]
    result = subprocess.run([*command,str(data)],
                            text=True,capture_output=True,timeout=120)
    require((result.returncode,result.stderr,result.stdout.splitlines()),
            (0,"",["'Residual.preserved' depends on axioms: [propext, Quot.sound]",f"{count} cleanup graphs"]))
    failed = subprocess.run([*command,str(bad)],text=True,capture_output=True,timeout=30)
    require((failed.returncode,"unsafe cleanup 0" in failed.stderr),(1,True))
    print(arch,sum(stats.values()),"residual conversions in",count,"bodies, changed result rejected")
