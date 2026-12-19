"""Project service launch effects through acyclic release MIR, including early returns."""
from functools import cache
import re
import subprocess
from abi import graph
from compose import require
from flow import edges
from graph_group import check_layouts
from values import bodies, check_lean, here, instructions


def read(files, title="Launch", count=13, extra=("::record_spawn_failure(", "failure"),
         *, arch=None, select=None):
    templates, code, hits = {}, {}, {}
    items = (here/(title+".mir.in")).read_text().strip().split("\n\n")
    if arch == "x86_64":
        items.extend((here/(title+".x86_64.mir.in")).read_text().strip().split("\n\n"))
    for item in items:
        head, body = item.split("\n",1)
        crate, name, sig = head.split(" ",2)
        if select is None or select(name):
            if arch == "x86_64":
                sig = sig.replace("libc::aarch64::stat", "libc::x86_64::stat")
            templates[crate,sig] = name, body
    for crate in sorted({k for k,_ in templates}):
        path, = [p for p in files if p.name.startswith(crate+"-")]
        text = path.read_text()
        for pos, sig, b in bodies(text):
            if (crate,sig) in templates:
                name, expected = templates.pop((crate,sig))
                require(graph(b),expected)
                hits[path.name,text.count("\n",0,pos)+1,sig] = title.lower(),name
            elif extra and crate == "rust_init" and extra[0] in sig:
                name = extra[1]  # also checked by chains
            else:
                continue
            code[name] = instructions(b)
    require((templates,len(hits),len(code)),({},count,count+int(extra is not None)))
    return code,hits


TIMERS = frozenset("newTimers addTimer sync wakeup wakeupItem tick readCron reloadCron tickCron".split())


def group(files, arch, title, count, reader, select=None):
    code,hits = read(files,title,count,None,arch=arch,select=select)
    return code,{k:(reader,n) for k,(_,n) in hits.items()}


def project(code, tests, labels, entry=0, stops=None, *, writes=None):
    """Compile successors into Lean conditionals. An unspecified switch is
    immaterial only if all its reachable arms give the same observation.
    Optional writes track one local across joins. None in tests reads it."""
    @cache
    def visit(pc, local=None):
        if writes and pc in writes:
            local = writes[pc]
        if stops and pc in stops:
            return stops[pc]
        block = code[pc]
        dest = edges(block)
        if not dest:
            require(block[-1],"return;")
            tail = "[]"
        elif len(dest) == 1:
            tail = visit(dest[0],local)
        else:
            arms = dict(zip(map(int,re.findall(r"(\d+): bb",block[-1])),dest))
            def arm(tag):
                return visit(arms.get(tag,dest[-1]),local)
            if pc not in tests:
                results = {visit(i,local) for i in dest if code[i][-1] != "unreachable;"}
                require(len(results),1)
                tail, = results
            elif isinstance(test := local if tests[pc] is None else tests[pc],int):
                tail = arm(test)
            else:
                require(test is not None,True)
                test,on,off = test if isinstance(test,tuple) else (test,1,0)
                yes,no = arm(on),arm(off)
                tail = yes if yes == no else f"(if {test} then {yes} else {no})"
        events = labels.get(pc,())
        for event in reversed(events.split() if isinstance(events,str) else events):
            tail = f"(.{event} :: {tail})"
        return tail
    return visit(entry)


def extract(c):
    # Events are bound to instructions by Launch.mir.in, including field
    # positions and call arguments. The switch inputs are callee contracts.
    def run(tests, labels, entry=0, stops=None):
        return project(c["start"],tests,labels,entry,stops)
    result = {
        "name": project(c["validName"],{2:"valid"},{3:"ok",8:"error"}),
        "hook": project(c["hook"],{3:"parseErr",8:"empty",15:"credErr"},
                        {6:"error",9:"skip",12:"credentials",17:"error",33:"command"}),
        "setup": project(c["setup"],{0:"configured",4:"invalid",11:"hookErr",12:"command",17:"spawnErr"},
                         {2:"run",7:"error",13:"error",15:"run",16:"spawn",29:"pid setup starting",32:"ok",38:"error"}),
        "finish": project(c["finish"],{1:"configured",8:"hookErr",10:"command",15:"spawnErr"},
                          {3:"skip",11:"error",13:"skip",14:"spawn",18:"pid finish stopping",21:"ok",27:"error"}),
        "prepare": run({2:"invalid",11:"parseErr",15:"empty",40:"credErr",44:"tty",49:"ttyErr",55:"nul"},
                       {i:"error" for i in (5,13,20,42,51,57)},stops={67:"[.prepared]"}),
        "pipe": run({67:"requested",69:"inRange",72:"socket",73:("three",3,4),84:"pipeErr"},
                    {79:"error",81:"pipe",86:"error"},67,{89:"[.prepared]"}),
        "spawn": run({109:"pipe",113:"spawnErr",114:"pipe",176:"once",181:"readiness"},
                     {108:"spawn",110:"closeWriter",176:"pid run",177:"starting",182:"starting",
                      185:"running",186:"ok",189:"closeReader",197:"error"},89),
        "failure": project(c["failure"],{0:"once",2:"(!socket)",4:"always",5:"held"},
                           {6:"retry",7:"starting",10:"failed"}),
        "child": project(c["child"],{7:"present",8:"after",13:"failed",16:"socket",23:"(!retry)",29:"pid"},
                         {5:"error",8:"dirty",10:"run",11:"setup",14:"record",17:"delay",19:"reset",
                          25:"unregister",30:"index",32:"result"}),
        "launch": project(c["launch"],{8:"present",11:"gate",18:"conflict",25:1,44:"socket",86:1,87:"manual"},
                          {5:"error",17:"error",26:"failed",28:"error",46:"trigger",48:"listener",
                           84:"error",90:"clear",92:"initial"}),
    }
    for phase, tag in enumerate(("setupExit","runExit","finishExit")):
        # Discriminants 3 and 4 mean remove and replace. Check all other
        # pending actions against the same normal path.
        for pending in range(5):
            row = project(c["processExit"],{2:1,3:phase,10:1,11:"failed",13:"empty",15:"(held != shutdown)",
                          87:"held",16:"free",19:"launchErr",43:1,45:"shutdown",47:pending,50:"hookErr",
                          51:"started",53:"pid",68:1,77:"configured",80:"configured"},
                          {11:"clearPid",17:"zero",18:"after",25:"log",38:"original",45:"clearPid",
                           54:"index",69:"clearPid saved",71:"finalize",75:"original finalize",
                           81:"finish",85:"finalize"})
            key = "removed" if phase==1 and pending>=3 else tag
            require(result.setdefault(key,row),row)
    # A normal exit reaches policy selection only after PID and pipe cleanup.
    result["exit"] = project(c["exit"],{9:"recheck",11:"held",13:"(!socket)",15:"gate",
        21:"once",23:"held",24:"bad",28:"manual",29:"manual",35:"socket",36:"bad",
        45:"bad",46:"onFailure",47:"always",62:"bad"},
        {0:"clearPid closeNotify",1:"deadlines",5:"unlink",8:"cgroup",11:"clear",16:"pending",
         19:"stopped",24:"clear",25:"oneshot",26:"failed",31:"clear",32:"stopped",
         33:"starting again",37:"stopped",38:"failed",50:"retry",61:"starting again",
         63:"stopped",64:"failed"})
    for action,key in enumerate(("finalize","finalize","finalize","remove","replace")):
        row = project(c["finalize"],{3:action,12:"present",20:"socket",21:"held",22:"again",
                      23:"recheck",24:"bad",26:"(!never)",28:"recheck",29:"long",30:"bad",37:"again"},
                      {6:"cleanup",7:"cleanup",8:"register",9:"prune",10:"dirty",
                       17:"policy",31:"zero",32:"delay",33:"reset",38:"unregister",40:"prune"})
        require(result.setdefault(key,row),row)
    result["cleanup"] = project(c["cleanup"],{13:"present",14:"pid"},
        {5:"unlink",7:"cgroup",8:"unlisten",9:"unregister",12:"take",15:"unindex",20:"prune",21:"dirty"})
    # A loop backedge must return to the next iterator sample. An early
    # function return is distinct from reaching that sample.
    for key,head,tests,events in (
        ("prune",3,{4:"more",9:"(!present)",12:"active",17:"running",20:1,21:"rd",25:"wr",33:1,34:"wr"},
         {19:"take",22:"closeReader",26:"closeWriter",35:"closeWriter",37:"invalidate"}),
        ("closePipes",2,{3:"more",7:"present",8:"rd",12:"wr"},
         {5:"take",9:"closeReader",13:"closeWriter"})):
        require(edges(c[key][head]),[head+1])
        require(project(c[key],{}, {},0,{head:"next"}),"next")
        result[key] = project(c[key],tests,events,head+1,{head:"[.next]"})
    return result


def validate(arch,files,out):
    check_layouts(arch,out,("rust_init",),{
        "service::ServicePhase": "Setup Run Finish",
        "service::ServiceState": "Pending Starting Running Stopping Stopped Failed Oneshot",
    })
    c,hits = read(files)
    verify(arch,out,"Launch",c,hits,extract,"validName",(
        ("validName",2,"0: bb4","0: bb3","checkedName false = [.error]"),
        ("hook",8,"otherwise: bb9","otherwise: bb10","build false true false = [.skip]"),
        ("setup",0,"0: bb2","0: bb1","beginSetup false true false true false = [.run]"),
        ("finish",15,"1: bb16","1: bb17","beginFinish true false true true = [.spawn,.error]"),
        ("start",49,"1: bb51","1: bb50","prepare false false false false true true false = [.error]"),
        ("start",73,"3: bb74","3: bb81","channel true true true true false = [.error]"),
        ("start",114,"1: bb189","1: bb192","spawn true true false false = [.spawn,.closeWriter,.closeReader,.error]"),
        ("launch",11,"0: bb13","0: bb12","admit true false false false false = [.error]"),
        ("child",13,"otherwise: bb14","otherwise: bb15",
         "attempt true false true true false false = [.dirty,.setup,.record,.delay,.reset,.unregister,.result]"),
        ("failure",2,"0: bb9","0: bb3","failure false true true false = [.failed]"),
        ("processExit",16,"0: bb17","0: bb18","setupExit false false false false false false = [.clearPid,.zero,.finalize]"),
        ("processExit",45,"otherwise: bb46","otherwise: bb47",
         "runExit true true false true true = [.clearPid,.original,.finalize]"),
        ("exit",45,"0: bb62","0: bb48",
         "leave false false false true false false false true false = cleared ++ [.stopped]"),
        ("finalize",21,"otherwise: bb37","otherwise: bb22",
         "final true true true false false false false true = [.policy,.unregister,.prune]"),
        ("finalize",3,"4: bb6","4: bb7","replacement = [.cleanup,.register,.prune,.dirty]"),
        ("cleanup",14,"1: bb15","1: bb17",
         "discard true true = [.unlink,.cgroup,.unlisten,.unregister,.take,.unindex,.prune,.dirty]"),
        ("prune",12,"otherwise: bb13","otherwise: bb14","sweep true true true false true true = [.next]"),
        ("closePipes",12,"otherwise: bb13","otherwise: bb16",
         "release true true false true = [.take,.closeWriter,.next]")))
    return hits


def verify(arch,out,title,c,hits,extract,first,changes,select=None):
    template = (here/(title+".lean.in")).read_text()
    names = re.findall(r"^theorem (\w+)",template,re.M)
    require({n for _,n in hits.values()} <= set(names),True)

    def emit():
        source = template
        for key,value in extract(c).items():
            require(source.count("@"+key+"@"),1)
            source = source.replace("@"+key+"@",value)
        return source+"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n"

    path = out/(arch+"-"+title.lower()+".lean")
    # Every observation used to kill a mutant must first hold on the release.
    def example(witness):
        return "example : "+witness+" := by decide +kernel\n"
    release = emit()
    path.write_text(release.replace("end Checked\n",
        "".join(example(w) for *_,w in changes)+"end Checked\n"))
    check_lean(path,names)
    # In-memory edge mutations must fail on concrete observations, without
    # relying on the exact graph comparison to reject the modified release.
    # Isolate each mutation. A different broken branch must never cause a
    # witness to fail on behalf of a change that it did not exercise.
    changed, lines = release.split("namespace Checked")[0], []
    for i,(name,pc,old,new,witness) in enumerate(changes):
        # Most mutations target terminators. Arithmetic can occur earlier.
        pc,index = pc if isinstance(pc,tuple) else (pc,-1)
        block = c[name][pc]
        term = block[index]
        require(term.count(old),1)
        block[index] = term.replace(old,new)
        body = emit().split("theorem "+first)[0].split("namespace Checked")[1]
        block[index] = term
        if select:
            body = select(body,witness)
        changed += f"namespace Change{i}\n"+body
        lines.append(str(changed.count("\n")+1))
        changed += example(witness)+f"end Change{i}\n"
    bad = out/(arch+"-"+title.lower()+"-negative.lean")
    bad.write_text(changed)
    # Collect every diagnostic even with warnings or more than 100 mutants.
    # The exact failing lines below are the acceptance criterion.
    p = subprocess.run(["lean","-j2","-DmaxErrors=0",str(bad)],
                       text=True,capture_output=True,timeout=120)
    bad.with_suffix(".log").write_text(p.stdout+p.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.",p.stdout)
    require((p.returncode,p.stderr,p.stdout.count("error:"),errors),(1,"",len(lines),lines))
    print(arch,len(names),title,"theorems and",len(lines),"changed paths rejected")


def observations(title,proofs,log,claims,count):
    """Recheck guest observations against the release-specific Lean definitions."""
    require(len(claims),count)
    arch = log.name.split("-")[0]
    source = proofs/arch/(arch+"-"+title+".lean")
    path = log.with_suffix(".lean")
    path.write_text(source.read_text()+"\nopen Checked\n"+"\n".join(claims)+"\n")
    with log.with_suffix(".proof").open("w") as output:
        subprocess.run(["lean","-j2",path],check=True,stdout=output,timeout=180)
    print(log.name,count,"observations checked by Lean")
