"""Release compression operand policy, dictionary validation and publication order."""
import re, subprocess
from abi import graph
from values import bodies
from compose import require
from launch_path import group, project, verify

NAMES = set("destination compressRun optionLevel job launch retire sink decodeLimited decodeChunk".split())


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
        r"^const compress::(run(?:::\{closure#(?:2|10)\})?::promoted\[(?:0|1|2|4|5|10)\]): [^\n]+ = \{\n(.*?)^\}",
        text,re.S|re.M)}
    require(defs["run::promoted[10]"],'_1 = const b"stdout"; _0 = &_1; return;')
    for i in (1,2,4,5):
        require(defs[f"run::promoted[{i}]"],'_1 = const b"-"; _0 = &_1; return;')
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
    h = c["retire"]
    first,last = re.findall(r"const (\d+)_i32",h[0][-1])
    require(h[59],["goto -> bb3;"])
    # Resolve each filesystem operand back to the source parameter or
    # the vector borrowed before the call, including both rename directions.
    origins = {"_2": ".source"}
    paths = []
    for start,call in ((14,15),(18,21),(32,39),(46,47)):
        ref, = re.findall(r"^(_\d+) = &_11;",h[start][-2])
        dst, = re.findall(rf"^(_\d+) = .*::deref\(move {ref}\)",h[start][-1])
        origins[dst] = ".sibling"
        paths.extend(origins[x] for x in re.findall(r"(?:move|copy) (_\d+)",h[call][-1])[1:])
    follow, = re.findall(r"::stat\(.*const (true|false)\)",h[21][-1])
    def replaceFlag(pc):
        flag, = re.findall(r"rename_noreplace\(.*const (true|false)\)",h[pc][-1])
        return flag
    # Follow keep and both "-" comparisons through the job tuple and the
    # captured field used again after the sink returns.
    require(r[687][0],"_296 = copy _11;")
    require(r[688][0],"_298 = &_292;")
    require("::eq(move _298, const compress::run::promoted[4])" in r[688][-1],True)
    require(r[691][0].startswith('_299 = const b"-" ') and "to_vec(move _299)" in r[691][-1],True)
    require(r[720][0],"_327 = copy _16;")
    require(r[721][0],"_329 = &_293;")
    require(r[723][0],"_330 = &_292;")
    for pc,local,ref,prom in ((721,328,329,2),(723,326,330,1)):
        require(r[pc][-1].startswith(f"_{local} = ") and
                f"::ne(move _{ref}, const compress::run::promoted[{prom}])" in r[pc][-1],True)
    fallback, = re.findall(r"_326 = const (true|false);",r[725][0])
    require(r[737][2],"_343 = (copy _292, move _344, move _326);")
    require(r[815][2].startswith("_433 = copy (((_428 as Some)") and r[815][2].endswith(".2: bool);"),True)
    require("_444 = &_433;" in r[815] and "remove: copy _444," in r[815][-2],True)
    require(l[11][:2],["_79 = no_retag copy (_1.5: &bool);","_11 = copy (*_79);"])
    require(l[53][-1].startswith("switchInt(copy _11)"),True)
    sink,parent = c["sink"],c["syncParent"]
    require("sync_parent(copy _87, move _47)" in l[57][-1],True)
    require("::slot(copy _1, move _2, const true)" in parent[0][-1],True)
    require("parts(move _13)" in parent[7][-1] and "at2(move _11, move _20" in parent[8][-1],True)
    require("fsync_fd(move _79, copy _2," in sink[65][-1],True)
    require("fsync_fd(move _18, move _19," in parent[14][-1],True)
    def dataOnly(op):
        flag, = re.findall(r"fsync_fd\(.*const (true|false)\)",op[-1])
        return flag
    k = c["outputKey"]
    require("::entry(copy _1, move _2, const true)" in k[0][-1],True)
    require(k[4][2:4],["_3 = copy _17;","_4 = copy _18;"])
    require(k[7][0],"_12 = copy (_3.0: i32);")
    require("fstat_fd(move _11, move _12)" in k[7][-1],True)
    require(k[10][:2],[f"_{19+i} = copy (((_9 as Continue).0: libc::stat).{i}: u64);" for i in range(2)])
    require(k[10][-4],"_16 = move _4;")
    fields = {"_19":"dev","_20":"ino"}
    dev,ino = re.findall(r"copy (_[0-9]+)",k[10][-3])
    require(k[10][-3],f"_15 = (copy {dev}, copy {ino}, move _16);")
    # One set outside the job loop, keyed by the tuple's destination.
    require(r[770][-1].startswith("_384 = ") and ">::new()" in r[770][-1],True)
    require(r[773][0],"_386 = &_283;")
    require(r[777][1],"_391 = &((*_459).1: alloc::vec::Vec<u8>);")
    require(r[781][0] == "_395 = &mut _384;" and "deref(copy _391)" in r[781][-1],True)
    for pc in (780,800):
        require(r[pc],["goto -> bb775;"])
    require("::eq(move _393, const compress::run::promoted[5])" in r[777][-1],True)
    require("::output_key(move _399, move _400)" in r[782][-1],True)
    require("::insert(move _395, move _403)" in r[786][-1],True)
    max64 = 2**64-1
    return dict(
        suffix=project(c["destination"],{0:"decode",6:"more",10:"matched",12:"empty",14:"slash",
                       18:"same",31:"already"},{},0,{19:".tar",23:".again",24:".strip",32:".reject",34:".append"}),
        **operands(r),
        toPipe=project(r,{687:"stdout",689:"stdin"},{},687,{691:"true",693:"false"}),
        removalFlag=project(r,{720:"keep",722:"namedOut"},{},720,{725:fallback,723:"namedIn"}),
        paths="["+",".join(paths)+"]",follow=follow,
        slots=f"{last} + 1 - {first}",claimFlag=replaceFlag(15),restoreFlag=replaceFlag(47),
        dataOnly=dataOnly(sink[65]),dirDataOnly=dataOnly(parent[14]),
        directory=project(parent,{2:"lookupErr",10:"openErr"},{0:"lookup",4:"openDir",5:"fail",12:"fail",14:"syncDir"}),
        finish=project(sink,{60:"failed",61:"remove",68:"syncErr"},
                       {62:"fail",65:"syncFile",70:"fail",72:"done"},59),
        attempt=project(h,{4:"more",16:"failed",17:("occupied",17,0),22:"bad",27:"same",
                        28:("single",1,2),29:"size",30:"mtime",31:"nanos",40:"unlinkErr",48:"restoreErr"},
                        {7:"fail",15:"moveAside",19:"fail",21:"inspect",39:"unlinkHeld",
                         42:"done",47:"restore",55:"report",56:"fail",57:"fail"},0,{58:"[.again]"}),
        key=f"({fields[dev]}, {fields[ino]}, leaf)",
        identify=project(k,{2:"lookupErr",9:"statErr"},{0:"lookup",5:"fail",7:"fstat",10:"ok",11:"fail"}),
        collision=project(r,{762:"many",763:"stdout",769:"statErr",776:"more",779:"pipe",
                           785:"keyErr",789:"fresh",796:"alias"},
                          {767:"collect",782:"key",786:"insert",794:"stat",
                           793:"reject",799:"reject",771:"fail",787:"fail"},762,
                          {804:"[.next]",780:"[.again]",800:"[.again]"}),
        dictionary=project(c["job"],{0:("regular",32768,0),3:"sized",10:"alias",17:"io"},
                           {6:"fail",11:"fail",15:"read",19:"setDict",20:"fail"}),
        terminal=project(l,{1:"pipe",2:"test",3:"decode",4:"force",7:"tty"},{},0,{8:"false",11:"true"}),
        guard=project(l,{11:"remove",12:("single",1,0),17:"bad",19:("regular",32768,0)},
                      {},11,{23:"false",20:"false",26:"true"}),
        target=project(l,{27:"pipe",34:("regular",32768,0),36:"same"},{29:"fstat",32:"stat"},
                       26,{37:"[.fail]",41:"[.ok]"}),
        publish=project(l,{52:"failed",53:"remove",60:"dirErr",66:"bad",72:"changed",74:"ctime",76:"nanos",82:"retireErr"},
                        {50:"output",54:"fail",57:"syncDir",61:"stat",62:"fail",68:"fail",78:"fail",80:"claim",84:"fail",86:"done"},50),
        sink=project(c["sink"],{0:"decode",4:"display",5:"listing",6:("ratioMax",max64,0),
                     7:("itemMax",max64,0),53:"parallel"},{},
                     0,{8:".direct",12:".limited",54:".parallel",56:".encode"}),
        body=project(c["sink"],{17:"error",19:0},{},15,{20:"true",51:"false"}),
        limited=project(c["decodeLimited"],{4:"bad",11:"io"},{2:"visit",7:"fail",9:"flush",13:"fail",15:"done"}),
        chunk=project(c["decodeChunk"],{0:"display"},{1:"exceptLegacy",4:"copy"}))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",len(NAMES),__name__,NAMES.__contains__)
    sysfiles = list(files[0].parent.glob("rustbox_sys-*.mir"))
    parent,_ = group(sysfiles,arch,"FileBindings",2,__name__,{"syncParent","outputKey"}.__contains__)
    c.update(parent)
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
        ("compressRun",687,"bb691","bb688","toPipe true false = true"),
        ("compressRun",689,"bb690","bb693","toPipe false true = true"),
        ("compressRun",720,"bb725","bb721","requested true true true = false"),
        ("compressRun",722,"bb724","bb723","requested false false true = false"),
        ("compressRun",(725,0),"false","true","requested false false false = false"),
        ("outputKey",2,"bb5","bb4","identify true false = [.lookup,.fail]"),
        ("outputKey",9,"bb11","bb10","identify false true = [.lookup,.fstat,.fail]"),
        ("outputKey",(10,-3),"_20","_19","outputKey 1 2 [] = (1,2,[])"),
        ("compressRun",785,"bb787","bb786","checkTarget true false false = [.collect,.key,.fail]"),
        ("compressRun",789,"bb791","bb790","checkTarget false false false = [.collect,.key,.insert,.reject]"),
        ("compressRun",793,"bb835","bb804","checkTarget false false false = [.collect,.key,.insert,.reject]"),
        ("compressRun",796,"bb797","bb800","checkTarget false true true = [.collect,.key,.insert,.stat,.reject]"),
        ("job",10,"bb11","bb13","dictionary true true true false = [.fail]"),
        ("job",17,"bb20","bb19","dictionary true true false true = [.read,.fail]"),
        ("launch",7,"bb8","bb10","terminal true false false false true = false"),
        ("launch",12,"bb13","bb14","canRemove true false false true = false"),
        ("launch",36,"bb37","bb39","target true true true = [.fstat,.fail]"),
        ("launch",52,"bb54","bb53","publish true true false false false = [.output,.fail]"),
        ("launch",72,"bb73","bb74","publish false true false true false = [.output,.syncDir,.stat,.fail]"),
        ("launch",82,"bb84","bb83","publish false true false false true = [.output,.syncDir,.stat,.claim,.fail]"),
        ("launch",60,"bb62","bb61","jobTrace false true true false false false false false = [.output,.syncDir,.fail]"),
        ("launch",74,"bb75","bb76","jobTrace false true false false false true false false = [.output,.syncDir,.stat,.fail]"),
        ("launch",76,"bb77","bb80","jobTrace false true false false false false true false = [.output,.syncDir,.stat,.fail]"),
        ("sink",60,"bb62","bb61","finish true true false = [.fail]"),
        ("sink",61,"bb64","bb72","finish false true false = [.syncFile,.done]"),
        ("sink",65,"const false","const true","dataOnly = false"),
        ("sink",68,"bb70","bb69","finish false true true = [.syncFile,.fail]"),
        ("syncParent",2,"bb5","bb4","directory true false = [.lookup,.fail]"),
        ("syncParent",10,"bb12","bb11","directory false true = [.lookup,.openDir,.fail]"),
        ("syncParent",14,"const false","const true","dirDataOnly = false"),
        ("retire",0,"256_i32","255_i32","slots = 256"),
        ("retire",15,"const true","const false","claimExclusive = true"),
        ("retire",15,"move _25","copy _2","retirePaths[1]? = some .sibling"),
        ("retire",21,"const false","const true","follow = false"),
        ("retire",21,"move _32","copy _2","retirePaths[2]? = some .sibling"),
        ("retire",39,"move _52","copy _2","retirePaths[3]? = some .sibling"),
        ("retire",47,"move _58, move _2","move _2, move _58","retirePaths[5]? = some .source"),
        ("retire",17,"17: bb58","16: bb58","attempt true true true false true true false false = [.moveAside,.again]"),
        ("retire",22,"bb23","bb24","recover true true true false false = [.moveAside,.inspect,.restore,.fail]"),
        ("retire",27,"bb37","bb28","recover false false true false false = [.moveAside,.inspect,.restore,.fail]"),
        ("retire",28,"bb36","bb29","recover false true false false false = [.moveAside,.inspect,.restore,.fail]"),
        ("retire",29,"bb35","bb30","safeHeld false true true = false"),
        ("retire",30,"bb34","bb31","safeHeld true false true = false"),
        ("retire",31,"bb33","bb32","safeHeld true true false = false"),
        ("retire",40,"bb41","bb42","recover false true true true false = [.moveAside,.inspect,.unlinkHeld,.restore,.fail]"),
        ("retire",47,"const true","const false","restoreExclusive = true"),
        ("retire",48,"bb49","bb57","recover false false true false true = [.moveAside,.inspect,.restore,.report,.fail]"),
        ("sink",7,"bb10","bb8","route true false false true false false = .limited"),
        ("sink",17,"bb20","bb19","bodyFailed true = true"),
        ("decodeLimited",4,"bb7","bb6","limited true false = [.visit,.fail]"),
        ("decodeLimited",11,"bb13","bb12","limited false true = [.visit,.flush,.fail]"),
        ("decodeChunk",0,"bb2","bb1","chunk false = [.copy]")))
    return hits


def operands(r):
    require(r[589][0],"_14 = BitOr(copy _14, move _193);")
    def auto(fmt):
        return project(r,{575:fmt,577:"test",579:"decode",581:"many"},{},575,
                       {617:"false",578:"true",584:"false",586:"allLz4"})
    require((auto(7),auto(0)),(auto(6),"false"))
    return dict(auto=auto(6),
        pop=project(r,{590:("two",2,0),592:"noOut",593:"multi",594:"stdout",597:"sentinel"},
                    {},590,{599:"true",604:"false"}),
        accept=project(r,{623:"explicit",624:"stdout",626:"named",630:("single",1,0)},
                       {},623,{632:"false",636:"true"}))

def observations(proofs,log,claims,count):
    """Recheck guest observations against the release-specific Lean definitions."""
    require(len(claims),count)
    arch = log.name.split("-")[0]
    source = proofs/arch/(arch+"-compressionjob.lean")
    path = log.with_suffix(".lean")
    path.write_text(source.read_text()+"\nopen Checked\n"+"\n".join(claims)+"\n")
    with log.with_suffix(".proof").open("w") as output:
        subprocess.run(["lean","-j2",path],check=True,stdout=output)
    print(log.name,count,"observations checked by Lean")
