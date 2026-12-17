"""Project the LZ4 legacy driver and the source loop at its refill boundary."""
import re
from abi import graph
from compose import require
from launch_path import project, read, verify
from values import bodies


def validate(arch, files, out):
    d, s = "legacyDecode", "legacyRead"
    code, hits = read(files, "CompressionTools", 2, None, select=(d,s).__contains__)
    # Bind both promoted references to the same live constant.
    path, = [p for p in files if p.name.startswith("rustbox_compression-")]
    text = path.read_text()
    refs = re.findall(r"^const legacy_decode(?:::\{closure#0\})?::promoted\[0\]: &\[u8; 4\] = \{\n(.*?)^\}", text, re.S|re.M)
    require([graph(b) for b in refs], ["_1 = const LEGACY; _0 = &_1; return;"] * 2)
    body, = re.findall(r"^const LEGACY: \[u8; 4\] = \{\n(.*?)^\}", text, re.S|re.M)
    # The constant MIR includes a cleanup block, unlike normal release bodies.
    magic, = re.findall(r"_0 = core::num::<impl u32>::to_le_bytes\(const (\d+)_u32\)", body)
    require(body.count("_0 = "), 1)
    lib, = [p for p in files if p.name.startswith("compcol-")]
    bound, = [graph(b) for _,sig,b in bodies(lib.read_text()) if sig.startswith("fn compress_bound(")]
    require(bound, "_3 = Div(copy _1, const 255_usize); _2 = Add(copy _1, move _3); "
                   "_0 = Add(move _2, const 16_usize); return;")

    def extract(c):
        size, = re.findall(r"compress_bound\(const (\d+)_usize\)", c[s][16][-1])
        op, = re.findall(r"as Ord>::(min|max)\(move _40, move _41\)", c[s][41][-1])
        return dict(magic=magic, size=size, op=op,
            driver=project(c[d], {2:("header",0,1), 7:"mismatch", 14:("consumed",0,1)},
                           {0:"read",5:"short",9:"bad",12:"consume",15:"drain",16:"failed"}),
            source=project(c[s], {2:"exhausted",5:("valid",0,1),7:"more",12:"magic",
                                  15:("zero",0,1),17:"large",25:("whole",0,1),
                                  32:("decoded",0,1),36:"empty"},
                           {3:"fill",8:"failed",10:"eof",14:"size",20:"bad",21:"resize",23:"read",
                            27:"short",29:"decode",34:"bad",38:"empty",39:"reset",44:"copy",45:"advance"},
                           2,{1:"[.again]"}))

    changes = [
        (d,2,"1: bb5","1: bb4","driver false false false = [.read,.short]"),
        (d,7,"otherwise: bb8","otherwise: bb10","driver true true false = [.read,.bad]"),
        (d,14,"0: bb15","0: bb17","driver true false true = [.read,.consume,.drain]"),
        (s,2,"0: bb40","0: bb47",
         "source false false false false false false false false false = [.copy,.advance]"),
        (s,5,"1: bb8","1: bb10",
         "source true false false false false false false false false = [.fill,.failed]"),
        (s,12,"otherwise: bb13","otherwise: bb14",
         "source true true true true false true true true false = [.fill,.again]"),
        (s,17,"otherwise: bb18","otherwise: bb21",
         "source true true true false false true false false false = [.fill,.size,.bad]"),
        (s,25,"1: bb27","1: bb26",
         "source true true true false false false false false false = [.fill,.size,.resize,.read,.short]"),
        (s,32,"1: bb34","1: bb36",
         "source true true true false false false true false false = [.fill,.size,.resize,.read,.decode,.bad]"),
        (s,36,"otherwise: bb37","otherwise: bb39",
         "source true true true false false false true true true = [.fill,.size,.resize,.read,.decode,.empty]"),
        (s,41,"::min(","::max(","count 3 1 1 = 1"),
    ]
    verify(arch,out,"LegacyPath",code,hits,extract,d,changes)
    return {k:("legacy_path",n) for k,(_,n) in hits.items()}
