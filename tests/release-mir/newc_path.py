"""Segment transitions and deferred alias delivery in the archive reader."""
import re
from launch_path import group, project, verify

keys = ("unpack readMember linkOrder hardLink symlinkPath selectedNewc decideNewc "
        "deliverNewc stageNewc flushNewc finishLinks releaseLink").split()


def extract(c):
    def p(index,pc,tests,events,stops=None):
        return project(c[keys[index]],tests,events,pc,stops)
    def ok(name):
        return name,0,1
    def op(i,pc):
        name, = re.findall(r"Ord>::(min|max)\(", c[keys[i]][pc][-1])
        return name
    def seg(i,pc):
        n, = re.findall(r"\(const (\d+)_u64,", " ".join(c[keys[i]][pc]))
        return n
    nxt = "[.next]"
    def direct(i,pattern,labels):
        callee, = re.findall(pattern, c[keys[i]][0][-1])
        return p(i,0,{},{0:labels[callee]})
    cap, = re.findall(r"Gt\(move _56, const (\d+)_usize\)",c[keys[7]][46][-2])
    return dict(cap=cap,
        walk=direct(2,r"::(call_\w+)\(move _5, move _4\)",{"call_mut":"visit","call_once":"once"}),
        resolve=p(1,29,{29:"known",33:"more"},{36:"queue"},{3:"[.group]",37:nxt}),
        walkSeg=seg(2,0), tarSeg=seg(4,4), replay=op(8,0), head=op(9,4),
        route=p(3,0,{0:"cpio"},{2:"cpio",4:"tar"}),
        selected=p(4,0,{3:"hit"},{2:"select",4:"visit",6:"skip"}),
        readTail=direct(10,r"_0 = (read_\w+)\(move _2, move _3\)",{"read_segments":"segments","read_prefix":"read"}),
        renumber=p(11,0,{3:ok("fits")},{0:"add",5:"visit",6:"fail"}),
        prepend=p(9,0,{1:"empty"},{2:"stream",7:"copy",9:"advance"}),
        read=p(5,0,{3:ok("parsed"),5:"tail",12:ok("decoded")},{1:"read",6:"fail",10:"decode",14:"fail",18:"flush"}),
        groups=p(6,0,{4:"more"},{0:"take",20:"done"},{8:"[.group]"}),
        waiting=p(6,9,{10:"more",14:ok("pass")},{11:"empty",16:"fail"},{15:nxt,3:"[.group]"}),
        boundary=p(7,0,{0:"over",3:"changed",7:ok("pass")},{2:"fail",4:"flush",9:"reset",10:"fail"},{12:"[.select]"}),
        choose=p(7,12,{15:"allNames",17:("listing",116,0),20:"other",22:"single",24:"hit"},
                 {13:"select",25:"visit",27:"skip",28:"lookup"},{30:"[.seen]"}),
        dispatch=p(7,30,{30:"payload",31:"sent",33:"unsaved",34:"hit",39:"waiting",42:"last",46:"over",
                         55:ok("pass"),71:"hit",72:"sent",76:"unsaved",85:ok("pass")},
                   {37:"conflict",40:"replace",43:"remove",46:"charge",48:"fail",49:"save",51:"exact",
                    53:"visit",56:"mark drain",57:"fail",73:"alias",77:"queue",79:"take",81:"release",
                    83:"replay",86:"mark",87:"fail"},{61:nxt,90:"[.cleanup]"}),
        aliases=p(7,61,{62:"more",66:ok("pass")},{63:"empty",68:"fail"},{67:nxt,90:"[.cleanup]"}),
        cleanup=p(7,90,{90:"last",92:"empty"},{94:"remove",99:"done"}),
        prepare=p(0,0,{2:ok("allowed"),12:"(walk || (unpack && !stdout))",17:ok("opened"),18:"walk",
                       23:ok("names"),31:"file"},
                  {0:"confine",5:"fail",13:"extract",14:"inputs",19:"fail",21:"names",25:"fail",32:"file"},{35:nxt}),
        identity=p(0,61,{63:"preserve",73:"walk",76:"stdin",81:ok("pass"),89:ok("pass")},
                   {64:"preserve",65:"mask",74:"none",78:"fstat",83:"fail",86:"stat",91:"fail",96:"limit"},{98:nxt}),
        root=p(0,35,{35:"extract",39:ok("present"),40:("dir",16384,0),49:ok("ready"),57:ok("ready")},
               {36:"stat",41:"fail",44:"fail",47:"prepare",51:"fail",55:"inputs",59:"fail"},{61:nxt}),
        complete=p(0,98,{98:ok("limit"),99:"walk",105:ok("pass"),111:ok("pass"),117:ok("finished"),122:ok("flushed")},
                  {100:"fail",103:"walk",107:"fail",109:"read",113:"fail",115:"finish",118:"flush",119:"fail",
                   124:"fail",126:"reverse"},{129:nxt}),
        metadata=p(0,129,{130:"more",135:ok("pass"),143:"missing"},
                   {133:"metadata",137:"fail",142:"find",146:"fail",147:"done"},{139:nxt}),
        first=p(1,0,{4:"group",8:"missing",10:"pending",14:"selfLink",20:ok("pass")},
                {0:"take",16:"fail",18:"publish",22:"fail",24:"insert"},{29:"[.resolve]",41:"[.hard]"}),
        target=p(1,44,{45:"more",48:"created",54:ok("present"),55:("regular",32768,0)},
                 {51:"stat",56:"fail",61:"fail"},{62:"[.check]",97:"[.soft]"}),
        link=p(1,62,{64:ok("present"),67:"selfLink",70:"keep",76:ok("valid"),81:"same",89:ok("pass")},
               {63:"stat",69:"fail",73:"stat",78:"fail",87:"stage",90:"insert",91:"fail"},{44:nxt}),
        soft=p(1,100,{101:"more",106:"selfLink",112:ok("pass")},
               {104:"stat",108:"fail",110:"stage",114:"fail",118:"clear",119:"done"},{117:nxt}))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",len(keys),__name__,keys.__contains__)
    changes = [
        (0,40,"16384: bb45","16384: bb43","root true true true true = [.stat,.prepare,.next]"),
        (0,81,"1: bb83","1: bb82","identity false false true false = [.mask,.fstat,.fail]"),
        (2,0,"::call_mut(","::call_once(","walk = [.visit]"),
        (1,33,"1: bb34","1: bb35","resolve true true = [.queue,.next]"),
        (0,117,"1: bb119","1: bb118","complete true false true false true = [.read,.finish,.fail]"),
        (1,48,"0: bb50","0: bb49","target true false true true = [.fail]"),
        (1,106,"otherwise: bb107","otherwise: bb109","soft true true true = [.stat,.fail]"),
        (3,0,"otherwise: bb1","otherwise: bb4","route true = [.cpio]"),
        (4,3,"0: bb6","0: bb4","selected false = [.select,.skip]"),
        (5,12,"1: bb14","1: bb13","read true true false = [.read,.decode,.fail]"),
        (6,14,"1: bb16","1: bb15","waiting true false = [.empty,.fail]"),
        (7,3,"otherwise: bb4","otherwise: bb5","boundary false true true = [.flush,.reset,.select]"),
        (7,39,"1: bb40","1: bb42","dispatch true false true false true true false true = [.replace,.visit,.mark,.drain,.next]"),
        (7,46,"otherwise: bb47","otherwise: bb49","dispatch true false true false false false true true = [.charge,.fail]"),
        (7,76,"0: bb79","0: bb77","dispatch false false false true false false false true = [.take,.release,.replay,.mark,.cleanup]"),
        (7,92,"0: bb97","0: bb93","cleanup true false = [.done]"),
        (8,0,"::min(","::max(","replay 1 4 = 1"),
        (9,1,"otherwise: bb2","otherwise: bb4","prepend true = [.stream]"),
        (10,0,"read_segments","read_prefix","readTail = [.segments]"),
        (11,3,"1: bb6","1: bb5","renumber false = [.add,.fail]"),
    ]
    verify(arch,out,"NewcPath",c,hits,extract,"linkOrder",[(keys[i],*rest) for i,*rest in changes])
    return hits
