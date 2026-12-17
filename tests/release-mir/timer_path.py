"""Project timer scheduling, cron validation and dispatch from release MIR."""
import re
from graph_group import check_layouts
from launch_path import group, project, verify, TIMERS


def extract(c):
    def path(name, tests, labels, start=0, stop=None):
        return project(c[name], tests, labels, start, None if stop is None else {stop:"[.next]"})
    def number(name, pc, pattern):
        n, = re.findall(pattern, " ".join(c[name][pc]))
        return n

    rows = dict(
        new=path("newTimers",{2:"pidOne"},{0:"blank",3:"reload",6:"empty",7:"clock",8:"create"}),
        add=path("addTimer",{},{5:"log",7:"fresh"}),
        begin=path("sync",{1:"pidOne"},{2:"reload",5:"take"},stop=8),
        sync=path("sync",{9:"more",15:"found",18:"same"},
                  {14:"search",16:"remove",19:"keep",24:"add"},9,8),
        wake=path("wakeup",{},{0:"clock",1:"age",4:"filter",5:"cron",6:"chain",7:"minimum"}),
        start=path("tick",{},{0:"cron",1:"clock",2:"age"},stop=5),
        zero=number("tick",14,r"Eq\(copy _22, const (\d+)_u64\)"),
        read=path("readCron",{4:"(!opened)",8:"missing",12:"(!opened)",19:"(!metadata)",
                             23:"file",26:"single",29:"(!root)",32:"writable",42:1},
                  {3:"openFile",9:"absent",14:"stat",15:"error",21:"error",35:"error",36:"read"}),
        flags=number("readCron",2,r"custom_flags\(move _5, const (\d+)_i32\)"),
        limit=number("readCron",36,r"read_text\(move _41, const (\d+)_usize\)"),
        mask=number("readCron",32,r"BitAnd\(move _36, const (\d+)_u32\)"),
        reload=path("reloadCron",{2:"(!ok)"},{0:"read",6:"replace",11:"log"}),
        minute=number("tickCron",8,r"Div\(copy _4, const (\d+)_u64\)"),
        day=number("tickCron",15,r"Div\(copy _4, const (\d+)_u64\)"),
        epochDay=number("tickCron",15,r"Add\(move _21, const (\d+)_u64\)"),
        week=number("tickCron",15,r"Rem\(move _20, const (\d+)_u64\)"),
        cron=path("tickCron",{1:"empty",4:"(!timeOk)",8:"seen",11:"(!utcOk)"},
                  {3:"clock",10:"store utc"},stop=17),
        job=path("tickCron",{18:"more",22:"matchesJob",29:"failed",39:1,48:0},
                 {20:"test",23:"shell",25:"args",27:"setup",28:"spawn",35:"log"},18,17))
    for tag, label in enumerate(("ms","calendar","dormant")):
        rows[label] = path("wakeupItem",{2:tag},{4:"none",5:"calendar",6:"millis"})
        rows[label+"Tick"] = path("tick",{6:"more",11:tag,16:"due"},
                                 {10:"test",13:"calendar",24:"run",25:"stamp"},6,5)
    return rows


def validate(arch, files, out):
    code,hits = group(files,arch,"InitEvents",9,__name__,TIMERS.__contains__)
    check_layouts(arch,out,("rustbox_init_core",),{"Wakeup":"InMillis1 Calendar1 Dormant"})
    base = (out/(arch+".lean")).read_text()
    verify(arch,out,"TimerPath",code,hits,lambda c: dict(extract(c),base=base,nofollow={"aarch64":"0x8000","x86_64":"0x20000"}[arch]),"newTimers",(
        ("newTimers",2,"1: bb3","1: bb5","createTimers true = [.blank,.reload,.empty,.clock,.create]"),
        ("addTimer",6,"bb7","bb8","add = [.log,.fresh]"),
        ("sync",18,"otherwise: bb19","otherwise: bb21","change true true true = [.search,.remove,.keep,.next]"),
        ("wakeup",4,"bb5","bb6","scan = [.clock,.age,.filter,.cron,.chain,.minimum]"),
        ("wakeupItem",2,"0: bb6","0: bb4","onWake (.ms 1) = [.millis]"),
        ("tick",16,"otherwise: bb17","otherwise: bb26","step true (.ms 0) false = [.test,.run,.stamp,.next]"),
        ("readCron",32,"0: bb36","0: bb33","readTable true false true true true true false = [.openFile,.stat,.read]"),
        ("reloadCron",2,"1: bb4","1: bb5","reload false = [.read,.log]"),
        ("tickCron",8,"otherwise: bb9","otherwise: bb10","minuteStep false true true true = [.clock]"),
        ("tickCron",22,"otherwise: bb23","otherwise: bb43","job true true false = [.test,.shell,.args,.setup,.spawn,.next]")))
    return hits
