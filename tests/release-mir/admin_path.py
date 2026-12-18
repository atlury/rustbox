"""PID 1 administrative requests, trigger files, timer jobs and watchdog paths."""
import json
import re
from flow import edges
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify


def protocol(c):
    # Prefixes come from the sending and receiving blocks separately.
    def literal(key,pc):
        data, = re.findall(r'const b?("[^"]*")'," ".join(c[key][pc]))
        return str(list(json.loads(data).encode()))
    frame = project(c["server"],{0:"ok",2:"empty",6:"newline"},{},stops={
        3:literal("emptyFrame",0), 7:literal("server",7)+" ++ body",
        10:literal("server",10)+" ++ body ++ "+literal("server",11),
        15:literal("server",15)+" ++ body ++ "+literal("server",16)})
    checks = {pc:"("+literal("response",pc-1)+".isPrefixOf wire)" for pc in (37,42,54)}
    checks.update({49:"bareOK",58:"busy",63:"wire.isEmpty"})
    response = project(c["response"],checks,{},36,
                       {39:"Event.ok",45:"Event.ok",51:"Event.ok",59:"Event.trigger",
                        60:"Event.error",65:"Event.trigger",69:"Event.error"})
    return dict(frame=frame,response=response)


def extract(c):
    def path(name, tests, labels, start=0, stops=None):
        return project(c[name],tests,labels,start,stops)
    # Rejected and Unavailable are distinct even though both are Err.
    # Service commands from the validation call to the CLI return or exit.
    routes = {}
    for i,verb in enumerate(("start","stop","restart","enable","disable","reload")):
        arms = {pc:0 for pc in range(135,147)}
        arms[141-i if i<5 else 135] = 1
        arms.update({81:"invalid",197:"failed"})
        routes[verb+"Cmd" if verb in ("enable","reload") else verb] = path("run",arms,{80:"validate",84:"stderr",171:"start",174:"stop",177:"restart",
            180:"enable",183:"disable",112:"reload",200:"stderr",204:"ok"},80,{85:"[.exit1]",201:"[.exit1]"})
        for n in range(5):  # four represents every larger arity
            tests = {4:int(n>0),7:n,9:0,36:n,63:n,91:"named" if i<5 and n==2 else 0}
            tests.update({j:0 for j in (*range(26,36),*range(51,63),77,78,79)})
            tests[34-i if i<5 else 59] = 1
            row = path("validate",tests,{82:"check",92:"ok",94:"error"})
            key = "accept" if i<5 and n==2 else "bare" if i==5 and n==1 else "deny"
            require(routes.setdefault(key,row),row)
    return dict(routes,
        usage=path("usage",{2:"failed"},{0:"write",6:"ok"},0,{4:"[.exit1]"}),
        watchdog=path("watchdog",{3:"off",9:"failed",14:"warn"},
                      {4:"log",8:"openDevice",20:"log",26:"configure",28:"write",29:"health",39:"log",45:"save"}),
        stale=path("stale",{2:"missing",9:"mtime",11:"length",16:"late"},
                   {6:"insert",13:"stamp",17:"stamp report"}),
        db=path("databaseText",{6:"passwd",5:"group"},{1:"none",2:"passwd",4:"group",7:"cache",8:"result"}),
        dbError=path("databaseError",{},{0:"read",1:"optional"}),
        inventory=path("inventory",{3:"failed"},{1:"visit",5:"ok",6:"error",7:"discard"}),
        listing=path("list",{4:"bad",11:"scriptsBad"},{2:"load",7:"error",9:"scripts",13:"error"},0,{16:"[.next]"}),
        script=path("list",{17:"more",21:"missing"},{18:"lookup",22:"insert",27:"markers",32:"print",36:"print"},
                    17,{16:"[.next]",40:"[.units]"}),
        unit=path("list",{41:"more",46:"enabled"},{44:"lookup",47:"yes",48:"no",71:"ok"},41,{51:"[.next]"}),
        kind=path("list",{52:"more",53:"source",58:"script",57:"down"},
                  {56:"marker",59:"down",60:"yes",66:"print"},52,{51:"[.next]",40:"[.units]"}),
        summary=path("summary",{28:"failed"},{0:"boot",1:"uptime",9:"hostname",16:"print",19:"print",22:"print",
                     26:"print",27:"mounts",50:"ok"},0,{33:"[.next]"}),
        mount=path("summary",{34:"more",38:"overlay"},{44:"print",50:"ok"},34,{33:"[.next]"}),
        valid=path("validName",{1:"valid"},{2:"ok",7:"error"}),
        service=path("service",{6:"missing",13:"invalid",23:"failed",24:"unavailable",25:1,
                     49:"stop",48:"start",47:"restart",58:"io",73:"io",88:"io"},
                     {9:"error",11:"check",15:"error",22:"send",26:"error",38:"ok",
                      42:"stop",44:"start",46:"restart",55:"write",70:"write",85:"write",
                      60:"error",75:"error",90:"error",98:"error",99:"ok"}),
        reload=path("reload",{1:"failed",3:"unavailable",19:"io"},
                    {0:"send",5:"error",15:"ok",17:"trigger",21:"error",24:"ok"}),
        request=path("requestReload",{1:"parent",5:"io"},{2:"mkdir",8:"error",11:"write",12:"result"}),
        enable=path("enable",{2:"missing",9:"invalid",18:"bad",22:"failed",23:"unavailable",28:"io"},
                    {5:"error",7:"check",11:"error",16:"set",19:"send",20:"error",25:"error",
                     26:"trigger",30:"error",49:"ok"}),
        marker=path("setEnabled",{2:"bad",9:"unknown",18:"dirErr",22:"enable",25:"present",30:"io",36:"present",40:"io"},
                    {0:"load",5:"error",7:"lookup",14:"error",15:"mkdir",20:"error",26:"unchanged",
                     27:"write",31:"changed",32:"error",37:"remove",41:"changed",42:"error",44:"unchanged"}),
        fetch=path("fetch",{1:"failed"},{0:"send",3:"cache",4:"live",5:"result"}),
        begin=path("status",{2:"failed"},{0:"fetch",5:"error",11:"print",15:"print"},0,{21:"[.next]"}),
        row=path("status",{22:"more",25:"skip",27:"empty",31:"enough"},{24:"ok",43:"print"},22,{21:"[.next]"}),
        cond=path("condition",{12:"set",11:1,15:"missing",21:"valid",37:"io",
                    46:"missing",51:"valid",64:"present",68:"io"},
                  {18:"error",20:"check",22:"mkdir",27:"error",34:"write",39:"error",43:"ok",
                   48:"error",50:"check",57:"error",65:"remove",70:"error",76:"ok"}),
        units=path("inventoryEntry",{3:"more"},{5:"lookup",7:"service"},3,{2:"[.next]",11:"[.timers]"}),
        timers=path("inventoryEntry",{12:"more"},{13:"lookup",15:"timer"},12,{11:"[.next]"}),
        assign=path("assign",{},{4:"decimal",5:"write",6:"result"}),
        cleanup=path("cleanup",{},{6:"remove",7:"discard"}),
        pet=path("pet",{2:"present",3:"healthy",6:"force",8:"due",11:"failed"},
                 {0:"lock",5:"clock",10:"write",17:"log",19:"disable",21:"stamp"}),
        keep=path("keepalive",{4:"missing",6:"healthy"},{0:"lock",7:"none",10:"none",13:"floor",14:"wait"}),
        rotate=path("rotation",{3:"prior",6:"early"},{0:"clock",1:"lock",7:"unlock",11:"stamp unlock",12:"rotate"}),
        run=path("timer",{2:"bad",14:"empty",22:"denied",35:"failed"},
                 {1:"parse",11:"log",21:"credentials",30:"log",33:"setup",34:"spawn",44:"log"}),
        due=path("due",{1:"valid",4:"clock",5:"hour",7:"minute",8:"prior"},
                 {3:"skip",6:"skip",11:"elapsed",13:"run",14:"skip"}),
        publish=path("publish",{2:"dirErr",9:"busy",15:"unreadable",19:"install",24:"invalid",
                               40:"createErr",47:"failed",57:"failed"},
                    {0:"openDir",5:"error",7:"lock",10:"read",11:"error",17:"error",21:"parse",
                     26:"error",38:"create",42:"error",44:"write",48:"cleanup",54:"remove",59:"error",61:"sync"}))


def observation(body,witness):
    # Each mutant observes one independent MIR projection. Compile that
    # definition verbatim, without all the unrelated graphs and routes.
    name = witness.removeprefix("safe ").split()[0]
    line, = (s for s in body.splitlines(True) if s.startswith("def "+name+" "))
    return line


def validate(arch,files,out):
    code,hits = group(files,arch,"InitAdmin",93,__name__)
    check_layouts(arch,out,("rust_init",),{"signal::ControlError":"Rejected1 Unavailable1"})
    # The other readers check these exact graphs and promoted constants.
    for alias,title,name in [("server","InitEvents","reply"), ("response","InitBoot","control")]:
        other,_ = group(files,None,title,1,__name__,lambda n:n==name)
        code[alias] = other[name]
    init, = (p for p in files if p.name.startswith("rust_init-"))
    promoted, = re.findall(r"^const signal::<impl [^\n]+>::reply::promoted\[0\]: [^\n]+\n(.*?)^\}",
                           init.read_text(),re.M|re.S)
    code["emptyFrame"] = [[promoted]]
    tables, changes = certify(code)
    verify(arch,out,"AdminPath",code,hits,tables,"validName",changes+(
        ("usage",2,"otherwise: bb3","otherwise: bb5","helpOutput true = [.write,.exit1]"),
        ("response",58,"0: bb60","0: bb59","response [69,82,82,32,120] false false = .error"),
        ("server",0,"0: bb15","0: bb1","frame false true false [] = [69,82,82,32,10]"),
        ("run",197,"1: bb198","1: bb202","cmdStart false true = [.validate,.start,.stderr,.exit1]"),
        ("validate",82,"bb85","bb93","accept true = [.check,.ok]"),
        ("watchdog",3,"otherwise: bb4","otherwise: bb6","arm true false true = [.log]"),
        ("stale",16,"otherwise: bb17","otherwise: bb18","record false false false true = [.stamp,.report]"),
        ("databaseText",5,"0: bb1","0: bb4","db false false = [.none]"),
        ("databaseError",0,"bb1","bb2","cached = [.read,.optional]"),
        ("inventory",3,"1: bb6","1: bb5","collect true = [.visit,.error,.discard]"),
        ("list",57,"otherwise: bb59","otherwise: bb60","kind true true true true = [.down,.print,.next]"),
        ("summary",38,"0: bb46","0: bb39","mount true false = [.next]"),
        ("validName",1,"0: bb3","0: bb2","name false = [.error]"),
        ("service",24,"0: bb26","0: bb25","control false false true false false false true false = [.check,.send,.error]"),
        ("reload",3,"0: bb5","0: bb4","refresh true false false = [.send,.error]"),
        ("requestReload",5,"1: bb8","1: bb7","trigger true true = [.mkdir,.error]"),
        ("enable",18,"1: bb20","1: bb19","toggle false false true false false false = [.check,.set,.error]"),
        ("setEnabled",25,"otherwise: bb26","otherwise: bb27","marker false false false true true false = [.load,.lookup,.mkdir,.unchanged]"),
        ("fetch",1,"0: bb4","0: bb3","source false = [.send,.live]"),
        ("status",31,"0: bb45","0: bb32","row true false false false = [.next]"),
        ("condition",51,"0: bb53","0: bb52","change false false false true false = [.check,.error]"),
        ("inventoryEntry",3,"1: bb5","1: bb6","units true = [.lookup,.service,.next]"),
        ("assign",4,"bb5","bb7","assignPid = [.decimal,.write,.result]"),
        ("cleanup",5,"bb6","bb8","removeGroup = [.remove,.discard]"),
        ("pet",3,"0: bb4","0: bb5","kick true false true false false = [.lock]"),
        ("keepalive",6,"0: bb10","0: bb9","keep false false = [.lock,.none]"),
        ("rotation",6,"otherwise: bb7","otherwise: bb8","rotateCall true true = [.clock,.lock,.unlock]"),
        ("timer",22,"1: bb23","1: bb24","launch false false true false = [.parse,.credentials,.log]"),
        ("due",7,"0: bb14","0: bb8","calendarCall true true true false false = [.skip]"),
        ("publish",47,"1: bb48","1: bb51","commit false false false true false false true = [.openDir,.lock,.read,.parse,.create,.write,.cleanup]")),select=observation)
    return hits


# Required edge and protected block in the checked InitAdmin graph.
# Dominance is universal over syntactic paths, even infeasible branches.
GATES = {
    "invalid": (1,2,3),  # line number assembled before diagnostic
    "commandError": (0,1,1),  # read_text result before closing file
    "sshdLine": (1,2,5),  # newline template before write
    "defaults": (1,2,5),  # hostname replacement template
    "enabled": (2,3,4),  # lookup before fallback
    "enabledName": (0,1,1),  # file write before mapping failure
    "usage": (2,5,6),  # return only on successful help output
    "cgroup": (53,54,61),  # memory size parse succeeds before memory.max write
    "size": (32,34,34),  # conversion before checked multiplication
    "fixed": (39,40,44),  # checked multiplication before addition
    "cpu": (9,10,10),  # fixed-point conversion before returning a quota
    "services": (22,23,56),  # valid service name before watchdog signal
    "calendar": (17,18,25),  # valid hour before returning the schedule
    "now": (0,2,6),  # UTC-only breakdown
    "parse": (58,59,62),  # parsed five-field mask before pushing a job
    "command": (14,17,64),  # real UID zero before crontab commit
    "getty": (80,81,81),  # checked name before login
    "priority": (35,36,36),  # valid facility before adding offset
    "logger": (43,44,64),  # connected before sending input lines
    "logPath": (7,10,11),  # length guard before send
    "logs": (106,110,141),  # single-link log before append
    "helpers": (15,17,32),  # successful init before getty
    "reply": (31,34,51),  # packet header checks before response
    "acquire": (125,127,127),  # valid mask before lease success
    "dhcp": (71,72,110),  # acquired lease before hook
    "tmpConfs": (21,22,32),  # matching extension before insertion
    "tmpfiles": (24,25,25),  # skip comments before rule processing
    "tmpLine": (140,141,146),  # ownership before changing permissions
    "lookup": (4,6,8),  # non-root fallback name resolution
    "lookupField": (7,8,8),  # read succeeded before owned text
    "clean": (19,20,23),  # age threshold before directory removal
    "database": (25,29,29),  # link count before reading
    "update": (9,10,120),  # exclusive lock before rename
    "sysusers": (2,3,8),  # report provisioning errors
    "provision": (49,51,73),  # nonempty rule set before update
    "member": (5,7,15),  # successful plan before account result
    "rotate": (35,36,40),  # copy success before truncation
    "rotateAll": (20,21,24),  # log suffix before rotation
    "setup": (46,47,47),  # preceding steps succeed before config
    "ask": (14,15,17),  # successful read before trim
    "yesNo": (23,15,21),  # first affirmative comparison failed before negative checks
    "hostname": (11,12,21),  # accepted hostname before write
    "timezone": (18,25,34),  # relative path before link
    "password": (17,18,20),  # status before reporting success
    "network": (34,35,41),  # interface file before resolver
    "hostKeys": (17,18,18),  # command success before Ok
    "sshd": (40,41,53),  # nonempty key before opening output
    "lbu": (59,60,64),  # media directory before config
    "apkcache": (18,19,26),  # confirmation before symlink
    "media": (21,22,26),  # directory before returning scanned path
    "writeConfig": (2,4,14),  # no existing config before write
    "updateField": (22,23,25),  # matching key before replacement
    "answer": (45,46,55),  # valid hostname before writing
    "install": (55,59,65),  # explicit confirmation before system install
    "sysMode": (77,78,93),  # rootfs copy before EFI installation
    "dataMode": (5,7,17),  # successful format before fstab
    "rootfs": (40,41,54),  # both pipeline statuses before directory creation
    "grub": (27,28,48),  # successful loader before config
    "target": (5,4,4),  # ARM architecture test before ARM target
    "extlinux": (32,35,35),  # failed config write propagates
    "runCmd": (32,33,33),  # child success before Ok
    "uuid": (20,21,24),  # matched mount point before UUID
    "kernel": (21,22,25),  # matching filename before selection
    "option": (3,4,4),  # -d fast path
    "init": (134,135,138),  # tmpfiles before binding control socket
    "top": (37,38,47),  # valid name before reading per-service status
}


# Additional independent checks on the same bodies. Each tuple is a
# separate cut; e.g. both installation modes require confirmation.
EXTRA = {
    "cgroup": [(87,88,99),(47,48,99),(1,4,15)],
    "services": [(41,42,56),(44,45,56),(45,46,56)],
    "calendar": [(9,11,25),(24,25,25)],
    "parse": [(1,3,62),(4,7,62),(45,47,62),(48,50,62),(51,55,62)],
    "command": [(2,4,64),(67,68,73),(72,73,73)],
    "getty": [(42,43,60),(56,57,60),(62,63,81),(74,75,81)],
    "logs": [(94,95,141),(99,100,141),(103,104,141),(118,119,141)],
    "dhcp": [(66,67,110),(71,72,125),(71,72,133)],
    "reply": [(7,9,51),(15,17,51),(23,25,51)],
    "tmpLine": [(43,45,137),(49,50,137),(110,111,137),(140,141,160)],
    "database": [(12,14,29),(18,19,29),(22,23,29)],
    "clean": [(19,20,27)],
    "update": [(9,10,70),(9,10,109),(32,33,120),(72,73,90),(89,90,95),(94,95,95)],
    "setup": [(15,17,47)] + [(pc,pc+1,47) for pc in (21,26,31,36,41)],
    "timezone": [(10,12,34),(14,16,34)],
    "install": [(55,59,63),(11,12,65),(19,20,65),(46,50,65),(19,20,63)],
    "sysMode": [(152,153,171),(92,93,93),(167,168,171)],
    "rootfs": [(37,38,54),(9,11,23),(17,18,23)],
    "runCmd": [(10,12,25),(28,29,33)],
    "init": [(133,134,138),(136,137,138),(138,139,160),(141,142,160)],
    "top": [(37,38,54),(37,38,61)],
}


def reachable(blocks, cut=None):
    todo, seen = [0], set()
    while todo:
        i = todo.pop()
        if i in seen:
            continue
        seen.add(i)
        for slot, j in enumerate(blocks[i]):
            if (i, slot) != cut:
                todo.append(j)
    return seen


def certify(code):
    # Project each vertex to whether reaching it requires crossing the
    # selected edge. Emit every distinct transition including loop backs.
    cuts, changes = {}, []
    for name, primary in GATES.items():
        blocks = list(map(edges,code[name]))
        live = reachable(blocks)
        cuts[name] = []
        for pc,target,goal in [*EXTRA.get(name,()),primary]:
            require(goal in live, True)
            slot = blocks[pc].index(target)
            region = reachable(blocks,(pc,slot))
            if goal in region:
                raise ValueError(("unguarded effect",name,pc,target,goal))
            cuts[name].append((pc,slot,target,region))
        # Perturb the primary edge only, with the original cuts frozen.
        if len(blocks[pc]) > 1:
            other = blocks[pc][1-slot]
            end = "," if f"bb{other}," in code[name][pc][-1] else "]"
            changes.append((name,pc,f"bb{other}{end}",f"bb{target}{end}",f"safe rule_{name} = true"))
        elif pc == 0:
            changes.append((name,0,"bb1,","bb2,",f"safe rule_{name} = true"))
        else:
            before, = [i for i,js in enumerate(blocks) if pc in js]
            changes.append((name,before,f"bb{pc},",f"bb{target},",f"safe rule_{name} = true"))

    def tables(c):
        values = extract(c)
        values.update(protocol(c))
        for key,name,pc in (("readMax","commandError",0),("tableMax","parse",1),
                            ("fieldMax","parse",35),("jobMax","parse",51),
                            ("firstLine","invalid",0),("logMax","logPath",7)):
            values[key], = re.findall(r"const (\d+)_usize", " ".join(c[name][pc]))
        for key,n in zip(("day","hour","hrem","minute","second"),re.findall(
                r"const (\d+)_u64", " ".join(c["now"][6]))):
            values[key] = n
        # The union overapproximates each separate two-colour graph.
        for name, rules in cuts.items():
            rows = {(i in region, j in region, (i,k,j) == (pc,slot,target))
                    for pc,slot,target,region in rules
                    for i,b in enumerate(c[name]) for k,j in enumerate(edges(b))}
            values["rule_"+name] = str(sorted(rows)).lower()
        return values
    return tables, tuple(changes)
