"""Check Try dispatch, both projections and cleanup after error conversion."""
from collections import Counter
import re
import subprocess
from compose import require
from flow import edges, order
from values import bodies, here, instructions, source as rust_source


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


def routes(code, sites, index):
    reached = set()
    for pc, block in enumerate(code):
        call = block[-1]
        if " as Try>::branch(" not in call:
            continue
        local, ty = re.fullmatch(r"_(\d+) = <(.+) as Try>::branch\(.+\) -> .+",call).groups()
        switch, = edges(block)
        disc, branch = code[switch]
        tag, tested = re.fullmatch(r"(_\d+) = discriminant\(_(\d+)\);",disc).groups()
        if not re.fullmatch(r"switchInt\((move|copy) "+tag+r"\) -> \[0: bb\d+, 1: bb\d+, otherwise: bb\d+\];",branch):
            raise ValueError(branch)
        zero, one, other = edges(code[switch])
        require(code[other],["unreachable;"])
        # Identify the conversion by its instructions, independently of the tag.
        error, = [i for i in (zero,one) if i in sites]
        good = one if error == zero else zero
        expected = "Option" if re.match(r"(core::option::)?Option<",ty) else "Result"
        if not re.fullmatch(r"(core::(option|result)::)?"+expected+r"<.+>",ty) or not re.match(
                r"_0 = <(core::(option|result)::)?"+expected+r"<",code[error][-1]):
            raise ValueError((ty,code[error][-1]))
        op = code[good][0]
        m = re.match(r"_\d+ = (?:copy|move) \(*\(\(_(\d+) as Continue\)\.0: ",op)
        if m:
            success = m[1]
            require(success != "0",True)
        else:
            if not re.fullmatch(r"(core::result::)?Result<(\(\)|(?:rustbox_sys::paths::)?Paths), .+>"
                                r"|(core::option::)?Option<\(\)>",ty):
                raise ValueError((ty,op))
            success = 0
        reached.add(error)
        kind, entry = sites[error]
        payload = code[error][:-1]
        if kind == "payload":
            op, = payload
            source, = re.search(r"\(_(\d+) as Break\)",op).groups()
            require(source != "0",True)
        else:
            require(payload,[])
            source = 0  # constant residual, no source local
            require(kind == "none",expected == "Option")
            if kind == "constant":
                zst = ty.rsplit(", ",1)[1][:-1]
                arg = {"()":"()", "core::fmt::Error":"core::fmt::Error",
                       "TryFromSliceError":"TryFromSliceError(())"}[zst]
                if f"Result::<Infallible, {zst}>::Err({arg})" not in code[error][-1]:
                    raise ValueError(code[error])
        yield local, tested, success, source, zero, one, error, index[entry], pc, switch
    require(reached,sites.keys())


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
    require("pub struct Paths(pub(crate) ());" in rust_source("crates/rustbox-sys/src/paths.rs"),True)
    data = out/(arch+"-cleanup.graphs")
    bad = out/(arch+"-cleanup-negative.graphs")
    wrong = out/(arch+"-route-negative.graphs")
    count, total, values, stats = 0, 0, 0, Counter()
    with data.open("w") as graphs, (out/(arch+"-residual.tsv")).open("w") as log:
        print("mir","line","block","kind","graph","entry","try_blocks",sep="\t",file=log)
        for path in files:
            text = path.read_text()
            line,previous = 1,0
            for pos,_,body in bodies(text):
                if "::from_residual(" not in body and " as Try>::branch(" not in body:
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
                checks = list(routes(code,sites,index))
                require(len(checks),body.count(" as Try>::branch("))
                total += len(checks)
                values += sum(row[2] != 0 for row in checks)
                records = [" ".join(map(str,row[:-2])) for row in checks]
                encoded = "|" + ";".join(records)
                if count == 0:
                    # Overwrite a real result after conversion, before returning.
                    mutated = code.copy()
                    end = next(i for i in index if code[i][-1] == "return;")
                    mutated[end] = ["_0 = move _1;", *code[end]]
                    bad.write_text(cleanup(mutated,[i for _,i in sites.values()])[1]+encoded+"\n")
                    # Invert the actual Continue/Break successors.
                    _,_,_,_,zero,one,_,_,_,switch = checks[0]
                    mutated = code.copy()
                    test,branch = code[switch]
                    mutated[switch] = [test,branch.replace(f"0: bb{zero}, 1: bb{one}",f"0: bb{one}, 1: bb{zero}")]
                    changed = next(routes(mutated,sites,index))
                    wrong.write_text(payload+"|"+" ".join(map(str,changed[:-2]))+"\n")
                print(payload+encoded,file=graphs)
                callers = {pc:[] for pc in sites}
                for *_,error,entry,pc,switch in checks:
                    callers[error].append(str(pc))
                for pc,(kind,i) in sites.items():
                    stats[kind] += 1
                    print(path.name,line,pc,kind,count,index[i],",".join(callers[pc]),sep="\t",file=log)
                count += 1
    payloads = {'aarch64':6597, 'x86_64':6595}[arch]
    require((count,stats),(1809,Counter(payload=payloads,constant=200,none=603)))
    require((total, values),{"aarch64":(7414,5318),"x86_64":(7412,5317)}[arch])
    command = ["lean","--run",str(here/"Residual.lean")]
    result = subprocess.run([*command,str(data)],
                            text=True,capture_output=True,timeout=120)
    require((result.returncode,result.stderr,result.stdout.splitlines()),
            (0,"",["'Residual.preserved' depends on axioms: [propext, Quot.sound]",
                   "'Residual.propagate' depends on axioms: [propext, Classical.choice, Quot.sound]",
                   f"{count} cleanup graphs"]))
    for path, reason in [(bad,"unsafe cleanup"), (wrong,"bad routing")]:
        failed = subprocess.run([*command,str(path)],text=True,capture_output=True,timeout=30)
        require((failed.returncode,reason+" 0" in failed.stderr),(1,True))
    print(arch,total,"Try routes through",sum(stats.values()),"conversions in",count,
          "bodies,",values,"Continue projections, changed result and swapped branches rejected")
