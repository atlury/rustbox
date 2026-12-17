"""ZIP extra-field, timestamp, and directory decisions from release MIR."""
import re
from launch_path import group, project, verify


def extract(c):
    z,t,d = (c[k] for k in ("extra64","mtime","central"))
    def number(body,pc,index=0):
        return re.findall(r"const (\d+)_u", " ".join(body[pc]))[index]
    rows = dict(
        extra=project(z,{2:"header",5:"over",9:"zip64"},{6:"error"},2,
                      {24:"[.again]",10:"[.field]",25:"[.endList]"}),
        missing=project(z,{25:"(u != c)",46:"u",26:"o",27:0},{28:"error",30:"ok"},25),
        slots=project(z,{10:"u",11:"shortU",16:"c",17:"shortC",21:"o",36:"o",
                         37:"shortO",42:"shortO",43:"u"},
                        {12:"error",14:"unpacked",18:"error",20:"packed",22:"error",
                         39:"offset",44:"offset",30:"ok"},10),
        width=number(z,11), sentinel=number(z,0),
        time=project(t,{1:"header",4:"over"},{37:"endList"},1,{7:"[.field]"}),
        epoch=number(t,32), scale=number(t,33,1),
        window=number(d,3), minimum=number(d,0), fixed=number(d,51), base=number(d,61), size=number(d,60),
        find=project(d,{0:"tiny",9:"more",13:"signature",15:"fits"},{1:"error",16:"found"},
                     0,{19:"[.again]",20:"[]"}),
        select=project(d,{31:"space",34:"magic"},{},31,{35:"[.wide]",100:"[.classic]"}),
        plain=project(d,{100:"disk",101:"other",102:"unequal",103:("countMax",65535,0),
                         104:("sizeMax",4294967295,0),105:("offsetMax",4294967295,0),110:"past"},
                      {107:"error",111:"error",113:"ok"},100),
        wide=project(d,{36:"disk",39:"multi",47:0,51:"short",55:"badMagic",60:"small",63:"past",
                         68:"other",71:"startDisk",81:0,88:0,89:"unequal",94:"outside"},
                     {41:"error",53:"signature",57:"error",65:"error",73:"error",96:"error",98:"ok"},35))
    for tag,key in ((21589,"ut"),(22613,"unix"),(10,"nt"),(0,"unknown")):
        rows[key] = project(t,{7:tag,8:"ntLen",9:"unixLen",10:"utLen",12:"flag",25:"attr",
                              27:"long",32:"modern"},{20:"ut",23:"unix",33:"nt"},7,{35:"[]"})
    return rows


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",3,__name__,{"extra64","central","mtime"}.__contains__)
    verify(arch,out,"ZipDirectory",c,hits,extract,"extra64",(
        ("extra64",5,"otherwise: bb6","otherwise: bb8","extra true true true = [.error]"),
        ("extra64",27,"0: bb28","0: bb30","missing false false true = [.error]"),
        ("extra64",37,"otherwise: bb22","otherwise: bb39",
         "slots true true true 23 = [.unpacked,.packed,.error]"),
        ("extra64",42,"otherwise: bb22","otherwise: bb44","slots false false true 7 = [.error]"),
        ("central",15,"0: bb17","0: bb16","probe false true true false = [.again]"),
        ("central",110,"otherwise: bb111","otherwise: bb113",
         "plain false false false false false false true = [.error]"),
        ("central",51,"otherwise: bb52","otherwise: bb53",
         "record 56 18446744073709551615 44 0 0 = [.error]"),
        ("central",63,"otherwise: bb64","otherwise: bb67",
         "record 56 0 18446744073709551615 0 0 = [.signature,.error]"),
        ("central",94,"otherwise: bb95","otherwise: bb98","record 56 0 44 0 1 = [.signature,.error]"),
        ("mtime",12,"0: bb14","0: bb13","stamp 21589 5 false false false false = []"),
        ("mtime",32,"0: bb34","0: bb33","stamp 10 32 false true true false = []")))
    return hits
