"""Project DeflatePool driver and loop transitions through release MIR."""
import re
from abi import graph
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify


def extract(c):
    # The cutpoints are the actual backedges, not arbitrary stops.
    require(c["poolPump"][31],["goto -> bb1;"])
    require(c["poolRead"][44],["goto -> bb1;"])
    size, = re.findall(r"\[const 0_u8; (\d+)\]", c["poolEncode"][8][0])
    rows = dict(size=size,
        encode=project(c["poolEncode"],{0:"reuse",10:"failed"},
                       {2:"fresh",3:"reset",8:"feed",11:"finish",12:"error"}),
        decode=project(c["poolDecode"],{1:"empty",4:"reuse",14:"failed"},
                       {3:"error",6:"fresh",7:"reset",12:"consume",15:"drain",16:"error"}),
        dispatch=project(c["poolRead"],{1:"done",4:"ended",6:"empty",11:"needs",13:"empty"},
                         {2:"ok",7:"done ok",8:"trailing error"},0,{14:"[.finish]",29:"[.decode]"}),
        finish=project(c["poolRead"],{17:"bad",19:"wrote",24:"last"},
                       {14:"finish",19:"status",20:"error",22:"emit",25:"done ok",26:"incomplete error"},14),
        chunk=project(c["poolRead"],{32:"bad",36:"wrote",39:"full",40:"used"},
                      {29:"decode",33:"drop",34:"error",36:"status",37:"emit",41:"stall error"},
                      29,{44:"[.again]"}))
    for tag,name in enumerate(("need","full","last")):
        rows[name] = project(c["poolPump"],{1:"finish",8:"bad",10:"wrote",16:"sinkErr",21:tag,
                              23:"(used || wrote)",24:"finish",25:"finish",28:"empty"},
                             {2:"finish",4:"encode",11:"error",14:"send",17:"ack",18:"error",
                              20:"drop",22:"stall error",26:"ok",29:"ok"},0,{31:"[.again]"})
    return rows


def validate(arch,files,out):
    c,hits = group(files,None,"CompressionTools",4,"deflate_path",
                   lambda n:n in {"poolEncode","poolDecode","poolPump","poolRead"})
    check_layouts(arch,out,("compcol",),{"traits::Progress":"named consumed written",
                                        "traits::Status":"InputEmpty OutputFull StreamEnd"})
    # Keep this projection self-contained even outside the full graph check.
    path, = [p for p in files if p.name.startswith("rustbox_compression-")]
    owner, = [k[2].split("::encode(")[0][3:] for k,(_,n) in hits.items() if n == "poolEncode"]
    constants = re.findall(r"^const "+re.escape(owner)+r"::[^\n]+::promoted\[(\d+)\]: [^\n]+ = \{\n(.*?)^\}",
                           path.read_text(),re.M|re.S)
    require([(i,graph(b)) for i,b in constants],
            [(str(i),"_1 = "+v+"; _0 = &_1; return;") for i,v in
             [(0,"[]"),(0,"StreamEnd"),(1,"OutputFull"),(2,"InputEmpty"),(3,"StreamEnd")]])
    verify(arch,out,"DeflatePath",c,hits,extract,"poolEncode",(
        ("poolEncode",10,"1: bb12","1: bb11","encode true true = [.reset,.feed,.error]"),
        ("poolDecode",14,"1: bb16","1: bb15","decode false false true = [.fresh,.consume,.error]"),
        ("poolPump",16,"1: bb18","1: bb17",
         "pump .last true false true true false true = [.finish,.send,.error]"),
        ("poolPump",23,"0: bb32","0: bb31",
         "pump .full false false false false false true = [.encode,.drop,.stall,.error]"),
        ("poolPump",28,"0: bb30","0: bb29",
         "pump .need false false false false true false = [.encode,.drop,.stall,.error]"),
        ("poolPump",25,"0: bb22","0: bb26",
         "pump .last false false false false false true = [.encode,.drop,.stall,.error]"),
        ("poolRead",1,"otherwise: bb2","otherwise: bb3","dispatch true false false false = [.ok]"),
        ("poolRead",19,"otherwise: bb22","otherwise: bb23",
         "flush false true true = [.finish,.status,.emit]"),
        ("poolRead",6,"0: bb8","0: bb7","dispatch false true false false = [.trailing,.error]"),
        ("poolRead",24,"0: bb26","0: bb25",
         "flush false false false = [.finish,.status,.incomplete,.error]"),
        ("poolRead",40,"0: bb41","0: bb44",
         "chunk false false true false = [.decode,.drop,.status,.stall,.error]"),
        ("poolRead",36,"otherwise: bb37","otherwise: bb38",
         "chunk false true false false = [.decode,.drop,.status,.emit]")))
    return hits
