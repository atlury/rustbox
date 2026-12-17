"""ZIP delivery, from header comparisons to final CRC and central count."""
import re
from abi import graph
from compose import require
from launch_path import group, project, verify
from values import bodies

R, M, C, S = "readZip", "zipMember", "zipChunk", "zipSummary"


def extract(c):
    def ok(test):
        return test,0,1
    def stage(pc,tests,actions,stop=None):
        return project(c[R],tests,actions,pc,{stop:"[.next]",146:"[.inspect]"})
    op, = re.findall(r"Ord>::(min|max)\(move _4, move _5\)", c[S][0][-1])
    # 0, file and directory share the same successor. All other kinds
    # take the default arm. Check the three method classes independently.
    def fmt(tag):
        return stage(86,{89:ok("kind"),91:ok("flags"),95:tag},
                     {93:"bad",96:"unsupported",97:"inflate",98:"stored"},100)
    require(len({stage(86,{89:k,91:ok("flags")},{93:"bad"},95)
                 for k in (0,32768,16384)}),1)
    return dict(op=op,stored=fmt(0),deflated=fmt(8),other=fmt(1),
        scan=project(c[R],{146:"more",149:"found"},{150:"wide",152:"narrow"},146,
                     {151:"[.advance]",160:"[.next]"}),
        chunk=project(c[C],{2:ok("readOK"),8:"over",10:ok("empty"),11:"short",16:"exact",
                            20:ok("probeOK"),21:ok("eof"),27:"badCRC"},
                      {0:"read",5:"error",7:"update",14:"length",17:"probe",22:"error",
                       25:"excess",26:"finish",29:"crc",31:"accept"}),
        member=project(c[M],{1:ok("empty"),4:ok("pass"),10:("verify",118,0),16:ok("fresh")},
                       {0:"init",2:"check",7:"error",11:"copy",13:"take",17:"visit",18:"error"}),
        start=stage(0,{3:ok("loaded"),10:ok("located")},{1:"read",6:"error",8:"locate",12:"error",15:"init"},16),
        directory=stage(17,{17:"short",21:"wrong",44:ok("fits"),45:ok("single"),
                           54:ok("extra"),60:ok("offset"),66:ok("size")},{18:"bad",22:"bad",46:"bad",
                           48:"bad",56:"bad",62:"bad",68:"bad"},71),
        names=stage(71,{71:ok("clean"),75:"empty",78:"slash",80:"fresh",83:"full"},
                    {73:"error",79:"insert",82:"bad",84:"full",259:"bad"},86),
        header=stage(100,{102:"overflow",106:"wrong",121:ok("start"),128:ok("stop"),134:"name",
                          136:"method",137:"flags",138:"dir",139:ok("zero")},
                     {108:"bad",123:"bad",130:"bad",140:"bad"},142),
        extra=stage(142,{142:ok("localFlag"),143:ok("packed"),144:ok("plain"),156:ok("valid")},
                    {145:"scan",154:"parse",158:"bad"},160),
        descriptor=stage(160,{160:"desc",164:"(central != local64)",267:"central",165:"short64",172:"short32",
                         179:"crc",180:"packed",181:"plain",185:"crc",186:"packed",187:"plain"},
                         {161:"strip",166:"short",168:"wide",173:"short",175:"narrow",182:"bad",188:"bad"},191),
        deliver=stage(191,{192:"selected",198:ok("fits"),207:("listing",116,0),210:ok("pass"),
                           216:"deflate",219:ok("pass"),225:ok("pass")},
                      {193:"add",200:"full",208:"list",212:"error",217:"inflate",221:"error",223:"stored",227:"error"},16),
        finish=stage(16,{16:"more",233:"mismatch"},{231:"count",235:"error",236:"accept"},17))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",4,__name__,(R,M,C,S).__contains__)
    cap, = [graph(b) for _,sig,b in bodies(files[0].read_text()) if sig.startswith("fn zip::read::{closure#7}(")]
    require(cap, "_3 = copy (*_2); _0 = Le(copy _3, const 4294967296_u64); return;")
    changes = [
        (R,95,"8: bb97","8: bb98","deflated true true = [.inflate,.next]"),
        (R,149,"1: bb150","1: bb151","scan true true = [.wide,.next]"),
        (S,0,"::min(","::max(","count 2 1 = 1"),
        (C,8,"otherwise: bb9","otherwise: bb10","chunk true true false false false false false false = [.read,.update,.length]"),
        (C,11,"otherwise: bb12","otherwise: bb15","chunk true false true true false false false false = [.read,.update,.length]"),
        (C,21,"otherwise: bb24","otherwise: bb26","chunk true false false false true true false false = [.read,.update,.probe,.excess]"),
        (C,27,"otherwise: bb28","otherwise: bb30","chunk true false false false true true true true = [.read,.update,.probe,.finish,.crc]"),
        (M,1,"0: bb2","0: bb9","member true false true true = [.init,.check,.error]"),
        (M,16,"1: bb18","1: bb17","member false false false false = [.init,.take,.error]"),
        (R,80,"0: bb82","0: bb81","names true false false false false = [.insert,.bad]"),
        (R,181,"otherwise: bb182","otherwise: bb184","descriptor true true false false false false false true = [.strip,.wide,.bad]"),
        (R,198,"1: bb200","1: bb199","deliver true false false true true = [.add,.full]"),
        (R,219,"1: bb221","1: bb220","deliver true true false true false = [.add,.inflate,.error]"),
        (R,233,"otherwise: bb234","otherwise: bb236","finish false true = [.count,.error]"),
    ]
    verify(arch,out,"ZipDelivery",c,hits,extract,"zipChunk",changes)
    return hits
