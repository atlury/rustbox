"""Project state and call ordering from the release event-loop MIR."""
import re
from abi import graph
from values import bodies
from compose import require
from launch_path import group, project, verify, TIMERS


def read(files):
    path, = [p for p in files if p.name.startswith("rust_init-")]
    text = path.read_text()
    code,hits = group(files,None,"InitEvents",59,__name__,lambda n:n not in TIMERS)
    minimum = [(sig.split("_1: ")[1].split(", _2:")[0], graph(body))
               for _,sig,body in bodies(text) if "::next_poll_timeout_ms::{closure#0}::{closure#0}(" in sig]
    (closure, body), = minimum
    require(closure+">(move _5, copy _2, move _6)" in code["timeoutItem"][0][-1],True)
    require(body, "_4 = no_retag copy (_1.0: &u64); _3 = copy (*_4); "
            "_0 = <u64 as Ord>::min(move _2, move _3) -> [return: bb1, unwind unreachable];\nreturn;")
    return code,hits


def extract(c):
    defs = []
    def emit(name, args, tests, effects, entry=0, stops=(), alias=None):
        cuts = {i:"[]" for i in stops}
        body = project(c[name],tests,effects,entry,cuts)
        params = f" ({args} : Bool)" if args else ""
        defs.append(f"def p_{alias or name}{params} : Trace := {body}")
    emit("conditionParse","empty optional pid route iface path user cmd",
         {2:"empty",5:"optional",10:"pid",14:"route",17:"iface",21:"path",25:"user",29:"cmd"},
         {6:"optional",8:"blocking",12:"pid",15:"route",19:"iface",23:"path",27:"user",31:"cmd",33:"bare"})
    for tag,pc in ((0,9),(2,29),(3,49),(4,64)):
        emit("conditionCheck","first second third",{0:tag,pc:"first",pc+4:"second",pc+8:"third"},
             {pc+10:"reject",25:"exists",44:"read",61:"exists",81:"exists"},
             alias="check"+str(tag))
    emit("conditions","",{},{3:"parse",4:"sample",5:"result"})
    emit("serviceNew","",{},{0:"now",1:"clone",4:"conditions",5:"init"})
    emit("stopSignal","pid kill",{0:"pid",3:("kill",9,15)},{2:"stop",4:"resume"})
    emit("killSignal","pid",{0:"pid"},{1:"kill"})
    emit("signalPid","low high adopted failed",{0:"low",1:"high",3:"adopted",7:"failed"},
         {4:"single",5:"group",9:"single"})
    emit("commandOption","",{},{0:"service",1:"tty",3:"format"})
    emit("env","dir more",{0:"dir",6:"more"},{1:"cwd",11:"env"},stops=(12,))
    emit("insert","missing",{2:"missing"},{1:"find",4:"insert",6:"update"})
    emit("new","more",{3:"more"},{5:"mkdir",9:"chmod",12:"watch",13:"watchdogs",17:"fingerprint",31:"init"},stops=(11,))
    emit("intern","short",{3:"short"},{0:"intern",4:"slot",5:"pipe",6:"target",7:"inactive"},stops=(8,))
    emit("sorted","",{},{1:"ids",2:"filter"})
    emit("bindControl","failed",{1:"failed"},{0:"bind",4:"install",10:"log"})
    emit("allocate","",{},{0:"old increment",1:"update"})
    emit("schedule","more existsAlready",{4:"more",10:"existsAlready"},{0:"pipes",8:"find",16:"log",19:"register"},stops=(18,20))
    emit("register","disabled socket failed",{3:"disabled",17:"socket",23:"failed"},
         {0:"allocate",2:"intern",5:"stopped manual",6:"store",22:"bind",26:"stopped",35:"failed",37:"store",40:"pending",41:"store"})
    emit("pipes","active absent failed",{106:"active",109:"absent",111:"failed"},
         {110:"pipe",114:"store",121:"log"},106,(128,))
    emit("pipeFilter","",{},{1:"find",2:"ok",3:"map"})
    emit("advance","failure present",{250:"failure",261:"present"},
         {249:"dependencies",258:"log",262:"failed clear",271:"dirty"},249,(272,411))
    emit("advance","present",{95:"present"},{103:"close",104:"ready"},95,(107,),"readiness")
    emit("dependencies","",{},{0:"lookup",2:"after",6:"logger",12:"before",15:"chain",16:"chain"})
    emit("settled","present waiting starting noPid pending",{1:"present",3:("waiting",0,2),7:"starting",9:"noPid",15:"pending"},
         {4:"settled",11:"settled",17:"blocked",18:"unlessReady"})
    emit("failed","present failed stopped noSocket",{15:"present",18:"failed",25:"stopped",27:"noSocket"},
         {13:"missing",23:"failed",32:"stopped"},14,(35,))
    emit("conflict","found",{3:"found"},{4:"direct",6:"sorted",7:"reverse"})
    emit("conflictFilter","",{},{1:"lookup",2:"active"})
    emit("reap","bad intr nonpositive known",{2:"bad",5:"nonpositive",7:"intr",14:"known"},
         {2:"wait",11:"decode",12:"remove",15:"dirty exit",17:"retry",20:"retry"},2,(1,))
    emit("step","shutdown dirty pending",{3:"shutdown",7:"dirty",10:"pending"},
         {0:"drain",1:"triggers",5:"tick",6:"reap",8:"control",11:"halt"},stops=(12,))
    emit("step","due dynamic dirty",{62:"due",67:"dynamic",72:"dirty"},
         {68:"sample",69:"advance",73:"write"},59,alias="periodic")
    emit("poll","allowed failed",{197:"allowed",203:"failed"},{200:"backoff",202:"launch",211:"log"},197,(216,217))
    emit("timeout","due",{26:"due"},{25:"retry",27:"floor",28:"timeout"},25,(31,))
    emit("timeoutItem","",{},{0:"choose",1:"store"})
    emit("dispatch","verb ping ps root",{4:"verb",12:"ping",11:"ps",7:("root",0,1)},
         {6:"empty",8:"pong",10:"status",14:"reply",16:"deny"},stops=(17,))
    emit("stop","remove live stopping",{21:"remove",25:"live",36:"stopping"},
         {21:"manual",24:"cancel",25:"clear dirty",35:"stopping deadline",37:"stop",45:"stopped"},21)
    for name in ("startRequest","restart"):
        emit(name,"valid known present conflict",{1:"valid",12:"known",20:"present",23:"conflict"},
             {2:"lookup",7:"reject",11:"reject",18:"reject",21:"conflict",29:"reject"},stops=(30,))
    emit("restart","remove once replace stopping",{36:"remove",42:"once",43:"replace",56:"stopping"},
         {41:"reject",42:"enable",45:"restart",47:"stopping clear",57:"stop"},36,alias="liveRestart")
    emit("pollConditions","present pid manual idle",{31:"present",32:"pid",33:"manual",34:"idle"},
         {44:"recheck stopping clear",45:"stop"},31,(50,))
    emit("restarts","more failed",{8:"more",12:"failed"},{4:"collect",10:"launch",20:"log"},stops=(25,))
    for tag in (0,1,2):
        emit("triggers","valid",{20:"valid",24:tag},{22:"unlink",28:"stop",30:"restart",32:"start"},20,(34,47),"trigger"+str(tag))
    emit("formatStatus","manual notStopping pid",{9:"manual",12:"notStopping",24:"pid"},
         {13:"manual",32:"pid",38:"noPid"},9,(40,))
    emit("writeStatus","written renamed",{3:"written",7:"renamed"},{0:"format",1:"temp",5:"rename",14:"direct"})
    emit("reloadCheck","requested marker auto changed",{0:"requested",5:"marker",10:"auto",14:"changed"},
         {4:"exists",6:"unlink",12:"fingerprint",37:"reload"},stops=(20,30,32))
    emit("reload","bad",{4:"bad"},{0:"tick",2:"load",7:"reject",9:"pipes",15:"sort",19:"collect"},stops=(20,))
    emit("stopAll","present live",{83:"present",84:"live"},{93:"stop"},82,(97,))
    emit("stopAll","present live",{110:"present",111:"live"},{120:"kill"},109,(124,),"escalate")
    emit("waitGroup","live expired",{7:"live",11:"expired"},{3:"tick",4:"reap",15:"clamp",16:"sleep"},stops=(17,))
    emit("reply","ok empty newline",{0:"ok",2:"empty",6:"newline"},
         {3:"plain",8:"multi",11:"line",16:"error"})
    emit("bindAt","parent bindErr flagErr",{2:"parent",12:"bindErr",22:"flagErr"},
         {3:"mkdir",7:"unlink",9:"bind",15:"reject",17:"chmod",19:"flags",24:"reject",25:"close",27:"ok"})
    emit("nextTimeout","cooldown",{6:"cooldown"},{4:"min",9:"floor",11:"cooldown"})
    emit("deadline","",{},{0:"elapsed",1:"saturate",2:"millis"})
    emit("acceptPending","full perUid capacity",{47:"full",48:"perUid",50:"capacity"},{52:"busy",56:"accept"},39,(53,57))
    emit("acceptPending","full evictable",{25:0,27:"full",31:"evictable"},
         {32:"remove",33:"close",35:"busy",56:"accept"},25,(57,71),"rootQuota")
    emit("collectReady","remove reply complete",{32:"remove",35:"reply",40:"complete"},
         {34:"remove",36:"reply",41:"remove",47:"decode",49:"trim",52:"queue",54:"next"},32,(56,))
    emit("writeFirst","path success",{0:"path",4:"success"},{1:"reject",5:"ok",10:"reopen",14:"store"})
    emit("writeClosure","short success",{1:"short",17:"success"},{10:"combined",15:"write",19:"newline"})
    emit("reserve","closed window recent full",{0:"closed",2:"window",6:"recent",7:"full"},
         {1:"reject",8:"reject",9:"increment",11:"reset"})
    emit("writeSecond","admit success",{2:"admit",10:"success"},{1:"reserve",4:"reject",11:"ok",14:"reopen",18:"store"})
    emit("init","existsAlready pid1",{2:"existsAlready",4:"pid1"},{3:"id",5:"store"})
    for mode in range(3):
        emit("log",("file" if mode==2 else "_file")+" "+("kernel" if mode else "_kernel"),{1:mode,5:"file",10:mode,14:"kernel"},{4:"file",13:"kernel",20:"stderr"},alias="log"+str(mode))
    emit("registerSocket","unix bindErr flagErr missing",{2:"unix",8:"bindErr",23:"bindErr",15:"flagErr",29:"flagErr",42:"missing"},
         {0:"remove",3:"unlink",5:"bind",10:"flags",11:"reject",18:"close reject",20:"bind",24:"flags",
          25:"reject",32:"close reject",44:"update",47:"insert",49:"ok"})
    emit("clearSockets","more unix",{4:"more",8:"unix"},{0:"take",6:"close",9:"unlink"},stops=(13,))
    emit("triggered","missing started",{1:"missing",3:"started"},{11:"start clear",14:"reject"})
    emit("backoff","missing",{1:"missing"},{2:"reset",3:"zero",5:"store"})
    data = {"defs":"\n".join(defs)}
    for name, pcs, fields in (
        ("acceptPending",(47,48,50),"nonroot sameUid total"),
        ("signalPid",(0,1),"low high"), ("reserve",(4,7),"duration count"),
        ("allocate",(0,),"stride"), ("writeClosure",(1,),"capacity"), ("timeout",(27,),"floor")):
        for pc, field in zip(pcs,fields.split()):
            data[field], = re.findall(r"const (\d+)_u", " ".join(c[name][pc]))
    data["seconds"], = re.findall(r"secs: (\d+)_u64, nanos:", c["deadline"][1][-1])
    for field in ("ready", "adopted_mainpid"):
        data[field], = re.findall(r" "+field+r": const (true|false),", " ".join(c["serviceNew"][5]))
    return data


def validate(arch,files,out):
    c,hits = read(files)
    verify(arch,out,"EventPath",c,hits,extract,"conditionParse",(
        ("conditionCheck",9,"otherwise: bb10","otherwise: bb11","p_check0 true false false = [.reject]"),
        ("signalPid",7,"otherwise: bb8","otherwise: bb12","p_signalPid false false false true = [.group,.single]"),
        ("stopSignal",3,"9: bb5","9: bb4","p_stopSignal true true = [.stop]"),
        ("schedule",10,"otherwise: bb11","otherwise: bb19","p_schedule true true = [.pipes,.find,.log]"),
        ("register",23,"1: bb25","1: bb26","p_register false true true = [.allocate,.intern,.bind,.failed,.store]"),
        ("dispatch",7,"otherwise: bb16","otherwise: bb17","p_dispatch true false false false = [.deny]"),
        ("restart",56,"otherwise: bb59","otherwise: bb57","p_liveRestart false false false true = [.enable,.restart,.stopping,.clear]"),
        ("pollConditions",33,"otherwise: bb47","otherwise: bb34","p_pollConditions true true true true = []"),
        ("writeStatus",3,"0: bb12","0: bb4","p_writeStatus false true = [.format,.temp,.direct]"),
        ("acceptPending",50,"otherwise: bb51","otherwise: bb54","p_acceptPending false false true = [.busy]"),
        ("acceptPending",31,"0: bb35","0: bb32","p_rootQuota true false = [.busy]"),
        ("reserve",7,"otherwise: bb8","otherwise: bb9","p_reserve false true true true = [.reject]"),
        ("triggered",3,"otherwise: bb12","otherwise: bb4","p_triggered false true = [.reject]")))
    return hits
