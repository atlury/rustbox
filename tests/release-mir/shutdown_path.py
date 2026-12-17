"""Project shutdown effects from release successors, including failed waits."""
import re
import subprocess
from itertools import product
from abi import graph
from compose import require
from flow import edges
from values import here, bodies, instructions, check_lean


def read(files):
    templates = {}
    for item in (here/"Shutdown.mir.in").read_text().strip().split("\n\n"):
        head, body = item.split("\n", 1)
        crate, name, sig = head.split(" ", 2)
        require(crate, "rust_init")
        templates[sig] = name, body
    path, = [p for p in files if p.name.startswith("rust_init-")]
    text = path.read_text()
    code, hits = {}, {}
    for pos, sig, b in bodies(text):
        if sig in templates:
            name, expected = templates.pop(sig)
            require(graph(b), expected)
            hits[path.name, text.count("\n",0,pos)+1, sig] = "shutdown", name
        elif any("::"+name+"(" in sig for name in ("step_once","poll_once","next_poll_timeout_ms","dispatch_control_request",
                                                 "stop_all","handle_service_process_exit")):
            # The initevents and launch readers checks the surrounding graph.
            name = sig.split("::")[-1].split("(")[0]
        else:
            continue
        require(name in code, False)
        code[name] = instructions(b)
    require((templates, len(hits), len(code)), ({},5,11))
    return code, hits


def trace(code, choices, pc=0, until=None):
    """Concrete switch values by block. Include the last block of a loop once."""
    path = []
    while pc not in path and pc != until:
        path.append(pc)
        block = code[pc]
        dest = edges(block)
        if not dest:
            require(block[-1] != "unreachable;", True)
            return path, None
        if len(dest) == 1:
            pc, = dest
        else:
            arms = re.findall(r"(\d+): bb\d+", block[-1])
            pc = dict(zip(map(int,arms),dest)).get(int(choices[pc]),dest[-1])
    return path, pc


def tables(code):
    def table(name, arity, row):
        # Lexicographic rows, false before true. Lean independently specifies
        # the expected effects for every input, including unused alternatives.
        rows = [row(*bits) for bits in product((False,True), repeat=arity)]
        return "@"+name+"@", "["+",".join(rows)+"]"

    def supervise(bound, stop, commit):
        path, loop = trace(code["supervise"], {1:bound,7:stop,14:commit})
        require(loop in (None,5), True)
        return events(path,{2:"bind",5:"step",9:"stop",10:"release",11:"mode",12:"finish",
                            16:"commit",19:"poll"})

    def server(stop):
        path, loop = trace(code["server"], {8:1,11:stop},7)
        require(loop,7)
        return events(path,{12:"reject",13:"dispatch"})

    def control(nonroot, reboot):
        # initevents checks field 1 is peer_uid and checks each string
        # comparison. Supply the result of comparing the first word.
        blocks = code["dispatch_control_request"]
        word = "reboot" if reboot else "shutdown"
        choices = {4:1,7:nonroot}
        for pc in (5,9,17,21):
            literal, = re.findall(r'eq\(copy _9, const "([a-z]+)"\)', blocks[pc][-1])
            switch, = edges(blocks[pc])
            choices[switch] = word == literal
        path, end = trace(blocks,choices)
        require(end,None)
        return events(path,{16:"reject",20:"powerFlag",22:"rebootFlag",40:"ack",41:"ack"})

    def events(path, names):
        return "["+",".join("."+names[i] for i in path if i in names)+"]"

    # Every successful poll and post-control path must sample the flag.
    # An observed stop transfers straight to return, never to activation.
    for name, start, test, choices in [
        ("step_once",0,"shutdown_requested",{3:1}),
        ("step_once",0,"shutdown_pending",{3:0,7:0,10:1}),
        ("step_once",0,"shutdown_pending",{3:0,7:1,10:1}),
        ("poll_once",63,"shutdown_pending",{64:0,68:1})]:
        blocks = code[name]
        path, end = trace(blocks,choices,start)
        require(end,None)
        at, = [i for i,pc in enumerate(path) if any(" = "+test+"()" in op for op in blocks[pc])]
        at = next(j for j in range(at+1,len(path)) if blocks[path[j]][-1].startswith("switchInt("))
        require(all(len(blocks[pc])==1 and blocks[pc][0].startswith(("goto ","return;","switchInt("))
                    for pc in path[at+1:]), True)

    # A trigger created after the sample must still have a queued wakeup.
    step = code["step_once"]
    early, _ = trace(step,{3:1})
    def position(name):
        i, = [j for j,pc in enumerate(early) if any(name+"(" in op for op in step[pc])]
        return str(i)

    def fallback(ctl, watch, pipe, init):
        timeout = code["next_poll_timeout_ms"]
        path, pc = trace(timeout,{68:ctl,71:watch,75:pipe,78:1 if init else 2},67,83)
        require(pc,83)
        if 79 not in path:
            return "none"
        bound, = re.findall(r"const \((\d+)_u64,\)", " ".join(timeout[79]))
        return "some "+bound

    # stop_all visits every occupied slot before the first service signal.
    # The adjacent layout check binds field 23 on each of the two types.
    stop = code["stop_all"]
    require(trace(stop,{6:1}),([0,1,2,3,4,5,6,8,10],5))
    require(stop[0][0],"((*_1).23: bool) = const true;")
    require(stop[8][1],"((*_11).22: bool) = const true;")
    require(stop[10][0],"((*_11).23: service::PendingAction) = const PendingAction::None;")

    def child(phase, failed, empty, hook):
        # Setup compares the two true flags using Ne and then tests the
        # manual-stop flag. Follow each arm to finalization or a new spawn.
        path, end = trace(code["handle_service_process_exit"],
                          {2:1,3:phase,10:1,11:failed,13:empty,15:False,87:True,16:True,
                           43:1,45:True,47:0,68:1,77:hook,80:hook})
        require(end,None)
        return events(path,{18:"launch",81:"launch",71:"saved",75:"current",85:"current"})

    stopped = [child(*args) for args in product(range(3), range(2), range(2), range(2))]

    def pid(reboot, trial, helper, timeout, retry_ok):
        # The initial helper_done local is true. Only a second wait can
        # overwrite it. Check that its definition reaches both uses.
        rows = []
        for failed_try, failed_mode in product(range(2),repeat=2):
            done = not (helper and timeout) or retry_ok
            path, end = trace(code["pidShutdown"], {
                1:reboot,20:helper,24:timeout,34:done,44:done,53:reboot,55:trial,
                57:failed_try,69:failed_mode,82:failed_mode})
            require(end,None)
            require((19 in path,29 in path),(True,helper and timeout))
            rows.append(events(path,{2:"marker",9:"remove",13:"term",14:"cont",16:"grace",
                19:"broadcast",22:"wait",25:"kill",28:"retry",36:"drain",41:"sync",
                43:"release",46:"unmount",48:"skip",49:"readonly",52:"sync",56:"trial",
                68:"restart",81:"power",93:"halt",96:"park"}))
        row, = set(rows)
        return row

    def unmount(found, spawned, timeout, status, nonzero):
        path, end = trace(code["unmount"],{2:found,10:not spawned,11:not spawned,
                         34:not spawned,17:timeout,19:status,20:nonzero})
        require(end,None)
        return events(path,{9:"spawn",13:"failed",16:"wait",21:"timeout",22:"failed",
                            23:"ok",24:"kill",27:"drain"})

    def wait(kind, expired):
        # Target, unrelated child, zero, ECHILD, other error.
        err = kind >= 3
        path, loop = trace(code["reap"],{5:err,8:kind<2,11:kind==0,15:kind==3,
                           20:expired,22:kind!=1,33:err})
        require((3 in path,4 in path),(True,True))
        if loop is not None:
            require((loop,6 in path,13 in path),(3,kind!=1,kind==1))
            return ".pause" if 26 in path else ".again"
        result, = [tag for pc,tag in [(12,"exit"),(16,"empty"),(21,"timeout")] if pc in path]
        return "."+result

    return dict([("@stopped@", "["+",".join(stopped)+"]"), ("@drain@", position("drain_trigger_inotify")),
                 ("@sample@", position("shutdown_requested")),table("fallback",4,fallback),
                 table("supervise",3,supervise),table("server",1,server),table("control",2,control),
                 table("shutdown",5,pid),table("unmount",5,unmount),
                 ("@wait@", "["+",".join(wait(k,e) for k in range(5) for e in (False,True))+"]")])


def regression(arch, code, out, source):
    # Change only branch targets in copies of the checked blocks. Re-extract
    # each table and demand a failed equality, not a parser failure.
    bad = {name: [b[:] for b in blocks] for name,blocks in code.items()}
    for name, pc, old, new in (
        ("handle_service_process_exit",3,"2: bb6","2: bb7"),
        ("dispatch_control_request",7,"otherwise: bb16","otherwise: bb17"),
        ("server",11,"otherwise: bb12","otherwise: bb13"),
        ("supervise",7,"otherwise: bb8","otherwise: bb13"),
        ("pidShutdown",44,"0: bb48","0: bb45"),
        ("unmount",20,"0: bb23","0: bb22"),
        ("reap",20,"otherwise: bb21","otherwise: bb23"),
        ("next_poll_timeout_ms",71,"otherwise: bb72","otherwise: bb82")):
        require(bad[name][pc][-1].count(old),1)
        bad[name][pc][-1] = bad[name][pc][-1].replace(old,new)
    # Reverse the two effects on the trigger path.
    a,b = bad["step_once"][1:3]
    a[0], b[0] = b[0].replace("bb3","bb2"), a[0].replace("bb2","bb3")
    marks = tables(bad)
    defs = source[:source.index("theorem supervise")]
    for key,value in marks.items():
        defs = defs.replace(key,value)
    cases = ("stopped 2 false false false = [.saved]", "control [true,true] = [.reject]", "request [true] = [.reject]",
             "iteration [false,true,true] = [.step,.stop,.release,.mode,.finish]",
             "Event.unmount ∉ shutdown [false,false,true,true,false]",
             "tool [true,true,false,true,false] = [.spawn,.wait,.ok]",
             marks["@drain@"]+" < "+marks["@sample@"],
             "fallback [false,true,false,true] = some 1000",
             "("+marks["@wait@"]+" : List Action)[5]? = some .timeout")
    text = defs+source[source.index("inductive Action"):source.index("inductive Reply")]
    lines = []
    for case in cases:
        lines.append(str(text.count("\n")+1))
        text += "example : "+case+" := by decide +kernel\n"
    path = out/(arch+"-shutdown-negative.lean")
    path.write_text(text+"end Checked\n")
    p = subprocess.run(["lean","-j2",str(path)],text=True,capture_output=True,timeout=120)
    path.with_suffix(".log").write_text(p.stdout+p.stderr)
    errors = re.findall(r"\.lean:(\d+):\d+: error: Tactic .decide.",p.stdout)
    require((p.returncode,p.stderr,p.stdout.count("error:"),errors),(1,"",len(lines),lines))


def validate(arch, files, out):
    code, hits = read(files)
    source = (here/"Shutdown.lean.in").read_text()
    template = source
    for key, value in tables(code).items():
        require(source.count(key),1)
        source = source.replace(key,value)
    names = re.findall(r"^theorem (\w+)",source,re.M)
    require({n for _,n in hits.values()} <= set(names), True)
    dest = out/(arch+"-shutdown.lean")
    dest.write_text(source+"".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(dest,names)
    regression(arch, code, out, template)
    print(arch, len(names), "shutdown theorems and nine changes rejected")
    return hits
