"""Release compression operand policy, dictionary validation and publication order."""
import re
from abi import graph
from values import bodies
from compose import require
from launch_path import group, project, verify

NAMES = set("destination compressRun optionLevel job launch sink decodeLimited decodeChunk".split())


def promoted(text,run):
    legacy, = re.findall(r"^const decode_limited::\{closure#1\}::promoted\[0\]: [^\n]+ = \{\n(.*?)^\}",
                         text,re.S|re.M)
    require(graph(legacy),"_1 = Legacy; _0 = &_1; return;")
    closure, = re.findall(r"::all::<(\{closure@[^}]+\})>",run[586][-1])
    test, = [graph(b) for _,sig,b in bodies(text) if sig.startswith("fn compress::run::{closure#6}(")
             and closure in sig]
    require(test,"_3 = no_retag copy (*_2); _4 = no_retag copy ((*_1).0: &[u8]); "
            "_0 = core::slice::<impl [u8]>::ends_with(move _3, move _4) -> [return: bb1, unwind unreachable];\nreturn;")
    defs = {k:graph(b) for k,b in re.findall(
        r"^const compress::(run(?:::\{closure#(?:2|10)\})?::promoted\[(?:0|10)\]): [^\n]+ = \{\n(.*?)^\}",
        text,re.S|re.M)}
    require(defs["run::promoted[10]"],'_1 = const b"stdout"; _0 = &_1; return;')
    bounds = {}
    for i,key,ty in [(2,"xz","u32"),(10,"zstd","i64")]:
        body = defs[f"run::{{closure#{i}}}::promoted[0]"]
        hi,shift,lo = re.findall(r'const (\d+)_[ui]\d+',body)
        require(body, f"_2 = Shl(const {hi}_{ty}, const {shift}_i32); "
                f"_1 = core::ops::RangeInclusive::<{ty}>::new(const {lo}_{ty}, move _2) -> "
                "[return: bb1, unwind unreachable];\n_0 = &_1; return;")
        bounds[key] = f"{lo} ≤ n ∧ n ≤ {hi} * 2^{shift}"
    return bounds


def extract(c):
    r,l = c["compressRun"],c["launch"]
    require(r[589][0],"_14 = BitOr(copy _14, move _193);")
    def auto(fmt):
        return project(r,{575:fmt,577:"test",579:"decode",581:"many"},{},575,
                       {617:"false",578:"true",584:"false",586:"allLz4"})
    require((auto(7),auto(0)),(auto(6),"false"))
    max64 = 2**64-1
    return dict(
        suffix=project(c["destination"],{0:"decode",6:"more",10:"matched",12:"empty",14:"slash",
                       18:"same",31:"already"},{},0,{19:".tar",23:".again",24:".strip",32:".reject",34:".append"}),
        auto=auto(6),
        pop=project(r,{590:("two",2,0),592:"noOut",593:"multi",594:"stdout",597:"sentinel"},
                    {},590,{599:"true",604:"false"}),
        accept=project(r,{623:"explicit",624:"stdout",626:"named",630:("single",1,0)},
                       {},623,{632:"false",636:"true"}),
        collision=project(r,{762:"many",763:"stdout",769:"statErr",775:"more",778:"named",782:"alias"},
                          {767:"collect",780:"stat"},762,{791:"[.next]",788:"[.again]",783:"[.reject]",771:"[.fail]"}),
        dictionary=project(c["job"],{0:("regular",32768,0),3:"sized",10:"alias",17:"io"},
                           {6:"fail",11:"fail",15:"read",19:"setDict",20:"fail"}),
        terminal=project(l,{1:"pipe",2:"test",3:"decode",4:"force",7:"tty"},{},0,{8:"false",11:"true"}),
        guard=project(l,{11:"remove",12:("single",1,0),17:"bad",19:("regular",32768,0)},
                      {},11,{23:"false",20:"false",26:"true"}),
        target=project(l,{27:"pipe",34:("regular",32768,0),36:"same"},{29:"fstat",32:"stat"},
                       26,{37:"[.fail]",41:"[.ok]"}),
        publish=project(l,{52:"failed",53:"remove",59:"bad",65:"changed",71:"unlinkErr"},
                        {50:"output",54:"fail",56:"stat",61:"fail",66:"fail",68:"unlink",73:"fail",75:"done"},50),
        sink=project(c["sink"],{0:"decode",4:"display",5:"listing",6:("ratioMax",max64,0),
                     7:("itemMax",max64,0),52:"parallel"},{},
                     0,{8:".direct",12:".limited",53:".parallel",55:".encode"}),
        body=project(c["sink"],{17:"error",19:0},{},15,{20:"true",51:"false"}),
        limited=project(c["decodeLimited"],{4:"bad",11:"io"},{2:"visit",7:"fail",9:"flush",13:"fail",15:"done"}),
        chunk=project(c["decodeChunk"],{0:"display"},{1:"exceptLegacy",4:"copy"}))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",len(NAMES),__name__,NAMES.__contains__)
    constants = promoted(files[0].read_text(),c["compressRun"])
    constants["effects"], = re.findall(r"^def staged : List Flags := (.*)$",
                                       (out/(arch+"-compose.lean")).read_text(),re.M)
    verify(arch,out,"CompressionJob",c,hits,lambda code: extract(code) | constants,"destination",(
        ("destination",12,"bb22","bb13","suffix true true true true false true false = .again"),
        ("destination",14,"bb15","bb16","suffix true true true false true true false = .again"),
        ("compressRun",577,"bb578","bb579","autoMulti true false true false = true"),
        ("compressRun",593,"bb604","bb594","pop true true true false false = false"),
        ("compressRun",597,"bb601","bb598","pop true true false true false = false"),
        ("compressRun",630,"bb631","bb634","accept true false true false = false"),
        ("compressRun",782,"bb783","bb786","collision true false false true true true = [.collect,.stat,.reject]"),
        ("job",10,"bb11","bb13","dictionary true true true false = [.fail]"),
        ("job",17,"bb20","bb19","dictionary true true false true = [.read,.fail]"),
        ("launch",7,"bb8","bb10","terminal true false false false true = false"),
        ("launch",12,"bb13","bb14","canRemove true false false true = false"),
        ("launch",36,"bb37","bb39","target true true true = [.fstat,.fail]"),
        ("launch",52,"bb54","bb53","publish true true false false false = [.output,.fail]"),
        ("launch",65,"bb66","bb68","publish false true false true false = [.output,.stat,.fail]"),
        ("sink",7,"bb10","bb8","route true false false true false false = .limited"),
        ("sink",17,"bb20","bb19","bodyFailed true = true"),
        ("decodeLimited",4,"bb7","bb6","limited true false = [.visit,.fail]"),
        ("decodeLimited",11,"bb13","bb12","limited false true = [.visit,.flush,.fail]"),
        ("decodeChunk",0,"bb2","bb1","chunk false = [.copy]")))
    return hits
