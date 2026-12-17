"""Readiness protocol, PID handoff and descriptor lifetime in PID 1 release MIR."""
from launch_path import project, read, verify
from compose import require


def extract(c):
    # Cut at iterator back edges. Each trace consumes one item or terminates.
    def path(name, tests, labels, start=0, stops=None):
        return project(c[name],tests,labels,start,stops)
    retry = {3:"[.next]"}
    ok = lambda name: (name,0,1)
    return dict(
        packet=path("receive",{}, {0:"reset"},stops={3:"[]"}),
        line=path("receive",{4:"more",8:"ready",11:"status",18:"pid"},
                  {7:"result",9:"flag",16:"status",23:"pid"},3,{25:"[.next]"}),
        listen=path("registerNotify",{1:"valid",23:ok("bound"),30:"owner",33:ok("converted"),
                    44:ok("nonblock"),48:ok("present")},
                    {7:"error",20:"bind",26:"error",34:"chown",41:"configure",46:"error",
                     54:"replace",56:"insert",58:"success"}),
        begin=path("drainNotify",{1:ok("present")},{},stops={5:"[.next]"}),
        drain=path("drainNotify",{6:"more",11:ok("received"),21:"ready",23:"pid",31:"extra"},
                   {10:"read",19:"parse",25:"queue",29:"read",40:"unregister"},6,{5:"[.next]"}),
        discard=path("unregister",{1:ok("present")},{2:"remove",11:"unlink"}),
        clear=path("clearNotify",{4:"more"},{0:"take",6:"close",13:"unlink"},stops={17:"[.next]"}),
        check=path("eligible",{1:"uid",6:"tgid",9:"parent",12:"session",16:"live",18:"four"},
                   {3:"reject",25:"reject",26:"endIds"}),
        proc=path("adoptFilter",{},{2:"format",4:"read"}),
        adopt=path("adopt",{0:"current",5:ok("credentials"),7:"configured",11:ok("metadata"),
                   18:ok("old"),24:"session"},{9:"metadata",17:"old",25:"candidate",27:"check"}),
        gate=path("applyEvents",{4:"more",9:"slot",12:"wrongPhase",15:"missing",17:("active",1,0)},
                  {},4,{**retry,20:"[.admit]"}),
        pid=path("applyEvents",{20:"supplied",21:"low",22:"high",23:"own",35:"busy",47:1,
                 50:"eligible",61:"changed",62:1},
                 {63:"remove",65:"store insert",66:"adopt dirty",76:"pidfile"},20,{**retry,90:"[.accept]"}),
        signal=path("applyEvents",{92:1,93:"ready",95:"seen"},{96:"mark",97:"dirty"},90,retry),
        mark=path("mark",{1:"starting",2:"oneshot",4:"run"},{5:"flag cancel running"}),
        pipe=path("pollPipe",{2:"opened"},{},stops={5:"[.next]"}),
        chunk=path("pollPipe",{5:"room",9:ok("success"),11:("eof",0,1),17:"newline",20:("retry",4,0)},
                   {6:"limit",8:"read",14:"endPipe",15:"count",18:"flag",21:"endPipe"},5,
                   {23:"[.next]",27:"[.publish]"}),
        publish=path("pollPipe",{30:1,33:"ready",36:1,38:"seen",43:"closed",44:"full",59:1},
                     {31:"store",37:"close",39:"mark",40:"dirty",60:"close"},27),
        watch=path("drainChanges",{0:"opened",3:ok("success"),5:("eof",0,1),11:("retry",4,0)},
                   {2:"read",7:"dirty",8:"close",10:"disable dirty",12:"close",15:"disable dirty"},
                   stops={16:"[.next]"}))


def validate(arch,files,out):
    c,hits = read(files,"Notify",11,("::mark_ready(","mark"))
    # Paired discriminants share the same successor, including both transient errors.
    for name,pc,arms in (("applyEvents",17,"1: bb19, 2: bb19"),("pollPipe",20,"4: bb22, 5: bb22"),
                         ("drainChanges",11,"4: bb13, 5: bb13")):
        require(arms in c[name][pc][-1],True)
    verify(arch,out,"Notify",c,hits,extract,"receive",(
        ("receive",8,"otherwise: bb9","otherwise: bb10","line true true false false = [.flag,.next]"),
        ("registerNotify",44,"1: bb46","1: bb45","listen true true false false false false = [.bind,.configure,.error]"),
        ("drainNotify",23,"0: bb27","0: bb24","drain true true false false false = [.read,.parse,.next]"),
        ("unregister",1,"0: bb2","0: bb5","discard true = [.remove,.unlink]"),
        ("clearNotify",4,"1: bb6","1: bb7","clear true = [.take,.close,.unlink,.next]"),
        ("eligible",16,"0: bb21","0: bb17","check true true true true false true = [.reject]"),
        ("adopt",24,"0: bb26","0: bb25","adoption true true true true true false = [.old]"),
        ("applyEvents",15,"otherwise: bb16","otherwise: bb17","gate true true false true true = [.next]"),
        ("applyEvents",21,"otherwise: bb24","otherwise: bb90","pid true true false false false true false = [.next]"),
        ("applyEvents",95,"otherwise: bb105","otherwise: bb96","signal true true = [.next]"),
        ("mark",2,"otherwise: bb8","otherwise: bb3","mark true true true = []"),
        ("pollPipe",17,"otherwise: bb18","otherwise: bb19","chunk true true false true false = [.limit,.read,.count,.flag,.publish]"),
        ("pollPipe",44,"0: bb63","0: bb45","publish false false false false = [.store]"),
        ("drainChanges",11,"4: bb13","4: bb12","watch true false false true = [.read]")))
    return hits
