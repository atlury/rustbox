"""Read the archive batch loop and its owned pthread map from both release crates."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    m,p,t = c["map"],c["parallel"],c["threads"]
    def size(b):
        n, = re.findall(r"const (\d+)_usize"," ".join(b))
        return n
    return dict(
        width=size(p[7]),maximum=size(m[1]),single=size(m[4]),limit=size(t[8]),auto=size(t[10]),
        choice=project(t,{3:"parsed",5:("zero",0,1),6:"pos",8:"fits"},
                       {},0,{7:".fixed",9:".automatic",4:".fail"}),
        source=project(p,{10:"room",14:"bad",15:("eof",0,1)},{12:"read",16:"fail",18:"last",19:"advance"},
                       10,{21:"[.check]",9:"[.again]",60:"[]"}),
        queue=project(p,{21:("empty",0,1),22:"first",28:"last"},{25:"truncate",27:"push"},21,
                      {4:"[.again]",32:"[.dispatch]"}),
        dispatch=project(p,{35:"bad"},{32:"map",37:"fail"},32,{40:"[.next]"}),
        output=project(p,{41:"present",44:"bad",50:"io",55:"last"},{46:"fail",48:"write",52:"fail",56:"done"},
                       41,{40:"[.next]",1:"[.again]"}),
        encoder=project(c["encodeFrame"],{5:"bad"},{3:"encode",7:"done",8:"fail"}),
        startup=project(m,{1:"large",4:"small",18:("init",0,1),22:("stack",0,1)},
                        {2:"fail",6:"sequential",8:"done",10:"pop",17:"init",19:"fail",
                         21:"stack",24:"destroy",25:"fail"},0,{28:"[.next]"}),
        spawn=project(m,{29:"present",38:("ok",0,1)},
                      {32:"transfer",37:"create",39:"reclaim",41:"error",43:"handle",
                       47:"destroy",49:"localIfOk"},29,{28:"[.next]",52:"[.join]"}),
        join=project(m,{53:"present",57:("ok",0,1),60:"null",62:("cancelled",2**64-1,0),72:"localDone"},
                     {56:"join",58:"error",64:"error",66:"reclaim",67:"push",73:"local",75:"result"},
                     53,{52:"[.next]"}),
        run=project(c["run"],{},{1:"reclaim",3:"apply",5:"transfer"}),
        local=project(c["mapArg"],{},{0:"apply"}))


def validate(arch,files,out):
    archive = [p for p in files if p.name.startswith("rustbox_archive-") and "fn archives::run(" in p.read_text()]
    c,hits = group(archive,arch,"ArchiveTools",3,__name__,{"encodeFrame","parallel","threads"}.__contains__)
    sys,workers = group(files,arch,"Platform",3,__name__,{"map","mapArg","run"}.__contains__)
    c.update(sys)
    hits.update(workers)
    require(len(hits),6)
    verify(arch,out,"WorkerPath",c,hits,extract,"threads",(
        ("threads",8,"bb4","bb7","count 9 = .fail"),
        ("parallel",14,"bb16","bb20","readStep true true false = [.read,.fail]"),
        ("parallel",22,"bb23","bb25","queue true false true = [.dispatch]"),
        ("parallel",35,"bb37","bb36","dispatch true = [.map,.fail]"),
        ("parallel",44,"bb46","bb45","output true true false false = [.fail]"),
        ("parallel",50,"bb52","bb51","output true false true false = [.write,.fail]"),
        ("encodeFrame",5,"bb8","bb7","frame true = [.encode,.fail]"),
        ("map",1,"bb2","bb3","start 9 true true = [.fail]"),
        ("map",22,"bb23","bb26","start 2 true false = [.pop,.init,.stack,.destroy,.fail]"),
        ("map",38,"bb39","bb42","spawn true false = [.transfer,.create,.reclaim,.error,.destroy,.localIfOk,.join]"),
        ("map",57,"bb58","bb59","collect true false false false false = [.join,.error,.next]"),
        ("map",60,"bb61","bb62","collect true true true false false = [.join,.error,.next]"),
        ("map",62,"bb63","bb65","collect true true false true false = [.join,.error,.next]"),
        ("map",72,"bb73","bb75","collect false false false false true = [.local,.result]")))
    return hits
