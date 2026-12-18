"""Project command and option switch trees and compose their effects with operand selection."""
import re
import compression_job
from abi import graph
from compose import require
from flow import edges
from graph_group import check_layouts
from launch_path import group, project, verify


def arms(block):
    dest = edges(block)
    return dict(zip(map(int,re.findall(r"(\d+): bb",block[-1])),dest)),dest[-1]


def words(r,root,miss):
    # A length switch selects a trie, whose byte edges must cover the entire
    # literal. A failed comparison must exit to the common fallback.
    def visit(pc,size=None,prefix=b""):
        if pc==miss:
            return
        if size==len(prefix):
            yield prefix.decode("ascii"),pc
            return
        choices,default = arms(r[pc])
        if size is None:
            if pc in (316,341):  # cached equality with length 2 (bb119)
                choices,default = {2:default},choices[0]
            for width,nxt in choices.items():
                yield from visit(nxt,width)
            yield from visit(default)
        else:
            index,width = re.search(r"\[(\d+) of (\d+)\]",r[pc][-1]).groups()
            require((int(index),int(width),default),(len(prefix),size,miss))
            for tag,nxt in choices.items():
                yield from visit(nxt,size,prefix+bytes([tag]))
    return dict(visit(root))


def alias(r,name,pc):
    suffix, = re.findall(r'const b"(\.[a-z0-9]+)"',r[pc][0])
    fmt, = re.findall(r"const (\w+);",r[pc][1])
    tags = {"Gzip":(2,".gz"),"Xz":(3,".xz"),"Bzip2":(4,".bz2"),"Zstd":(5,".zst"),"Lz4":(6,".lz4")}
    tag_number,expected = tags[fmt]
    require(suffix,expected)
    decode = False
    pc, = edges(r[pc])
    while pc not in (73,104,105):
        if len(edges(r[pc]))==1:
            k,n,b = re.findall(r"\[(\d+) of (\d+)\]; _8 = Eq\(copy _\d+, const (\d+)_u8\);"," ".join(r[pc]))[0]
            require(int(n),len(name))
            decode = ord(name[int(k)])==int(b)
            pc, = edges(r[pc])
            continue
        choices,default = arms(r[pc])
        if pc in (859,864,103,89,97):
            tag = {859:len(name)==6,864:len(name)==6,103:decode,89:len(name),97:len(name)}[pc]
        else:
            k,n = re.search(r"\[(\d+) of (\d+)\]",r[pc][-1]).groups()
            require(int(n),len(name))
            tag = ord(name[int(k)])
        pc = choices.get(tag,default)
    def ends_with(block):
        ending, = re.findall(r'const b"(.*?)"',r[block][0])
        return name.endswith(ending)
    keep = project(r,{109:tag_number},{},109,{110:"false",111:"true"})
    flags = ",".join(str(x).lower() for x in (pc==104 or ends_with(105),ends_with(107),name=="lz4cat"))
    return f'("{name}","{suffix}",{flags},{keep})'


def extract(c):
    r = c["compressRun"]
    aliases = [alias(r,k,v) for k,v in sorted(words(r,0,1).items())]
    # Targets bound to the concrete slot assignments in ArchiveTools.mir.in.
    actions = {382:"rest",379:"stdout",378:"decode",377:"encode",376:"test",375:"list",
        374:"force",373:"keep",372:"remove",560:"quiet",371:"noName",370:"fast",369:"best",
        368:"favor",367:"multi",366:"legacy",364:"threads",380:"version",381:"help",365:"ultra",
        363:"single",362:"reject",361:"reject",360:"reject",359:"reject",358:"reject",357:"reject",
        355:"output",356:"xzCheck",556:"quiet",513:"noName",512:"multi",511:"ell",
        514:"keep",515:"force",516:"test",517:"stdout",518:"encode",519:"decode",520:"threads"}
    for pc in (110,111,372,373,514):
        require(r[pc][0],"_16 = const "+("false;" if pc in (110,372) else "true;"))
    for pc in (376,516):
        require(r[pc][0],"_18 = const true;")
    for pc in (377,378,518,519):
        require(r[pc][0],"_7 = const "+("true;" if pc in (378,519) else "false;"))
    for pc in (379,517):
        require(r[pc][0],"_11 = const true;")
    flags = words(r,119,120) | words(r,415,271) | words(r,326,327)
    flags.update(("-"+chr(k),v) for k,v in arms(r[506])[0].items())
    options = [f'("{k}",.{actions[v]})' for k,v in sorted(flags.items())]
    def branch(start,tests,yes,no):
        return project(r,tests,{},start,{yes:"true",no:"false"})
    def level(tag):
        routes,default = arms(r[565])
        pc = routes.get(tag,default)
        if pc==566:
            expr = "(n < 1 ∨ n > 9)"
        else:
            bound, = re.findall(r"const (\d+)_u8",r[pc][0])
            expr = f"(n > {bound})"
        return branch(564,{564:"specified",565:tag,571:expr},575,572)
    # Legacy and current LZ4 share the multi-input and favor-decode guards.
    for pc in (367,368,512):
        choices,_ = arms(r[pc])
        require(choices[6],choices[7])
    prefix, = re.findall(r'const b"(.*?)"',r[120][0])
    width, = re.findall(r'start: (\d+)_usize',r[414][-1])
    require(len(prefix),int(width))
    require(r[562][:2],["_183 = copy _13;","_18 = BitOr(copy _18, move _183);"])
    require(r[563][:2],["_7 = const true;","_11 = const true;"])
    return dict(aliases="["+",".join(aliases)+"]",options="["+",".join(options)+"]",
        short=project(r,{536:"lz4",539:"gzip"},{},511,{537:".legacy",540:".list",507:".reject"}),
        longList=branch(375,{385:"gzip"},386,120),legacy=branch(366,{395:"lz4"},396,120),
        favor=branch(368,{368:("lz",6,0)},392,120),multi=branch(367,{367:("lz",6,0)},394,120),
        prefix=f'"{prefix}"',width=width,attached=branch(413,{413:"matched"},414,415),
        number=branch(508,{508:"(48 ≤ c)",510:"(c ≤ 57)"},509,507),
        parsed=branch(550,{550:"bad"},551,552),
        value=branch(355,{470:"missing"},471,472),
        operand=branch(498,{498:"dash",499:"longer"},354,500),
        test=branch(562,{562:"testing"},563,564),
        lzLevel=level(6),legacyLevel=level(7),gzLevel=level(0),
        renameIn=branch(608,{608:"stdin"},609,611),renameOut=branch(613,{613:"stdout"},614,615),
        implicit=branch(618,{618:"empty"},619,621),
        workers=branch(643,{643:"legacy",644:"parallel"},649,645),
        **compression_job.operands(r))


def validate(arch,files,out):
    check_layouts(arch,out,("rustbox_compression",),{
        "Format":"Plain Deflate Gzip Xz Bzip2: Zstd Lz4: Legacy"})
    keys = {"compressRun"}
    c,hits = group(files,arch,"ArchiveTools",len(keys),__name__,keys.__contains__)
    text = files[0].read_text()
    compression_job.promoted(text,c["compressRun"])
    constants = {int(i):graph(b) for i,b in re.findall(
        r"^const compress::run::promoted\[(\d+)\]: [^\n]+ = \{\n(.*?)^\}",text,re.M|re.S)}
    for i,fmt in ((7,"Legacy"),(12,"Gzip"),(13,"Lz4"),(14,"Gzip"),(27,"Lz4"),(28,"Gzip"),(29,"Gzip")):
        require(constants[i],f"_1 = {fmt}; _0 = &_1; return;")
    for i,value in ((8,"-"),(9,"stdout"),(30,"lz4cat")):
        require(re.findall(r'const b"(.*?)"',constants[i]),[value])
    require(re.findall(r'const (\d+)_u8',constants[11]),["1","9"])
    pair = '["a.lz4","b.lz4"]'
    cases = (
        ((105,0),'b"cat"','b"dog"','aliases.lookup "xzcat" = some (".xz",true,true,false,false)'),
        ((107,0),'b"cat"','b"dog"','aliases.lookup "bzcat" = some (".bz2",true,true,false,false)'),
        (109,"5: bb111","5: bb110",'aliases.lookup "unzstd" = some (".zst",true,false,false,true)'),
        (109,"6: bb111","6: bb110",'aliases.lookup "lz4c" = some (".lz4",false,false,false,true)'),
        (506,"116: bb516","116: bb515",'options.lookup "-t" = some .test'),
        (101,"bb102","bb73",'aliases.lookup "unlz4" = some (".lz4",true,false,false,true)'),
        (506,"107: bb514","107: bb515",'options.lookup "-k" = some .keep'),
        (506,"99: bb517","99: bb515",'options.lookup "-c" = some .stdout'),
        (506,"100: bb519","100: bb518",'options.lookup "-d" = some .decode'),
        (506,"108: bb511","108: bb514",'options.lookup "-l" = some .ell'),
        (270,"bb368","bb367",'options.lookup "--favor-decSpeed" = some .favor'),
        (385,"bb386","bb387","canList true = true"),
        (413,"bb414","bb415","attached true = true"),
        (470,"bb472","bb471","outputArg true = false"),
        (510,"bb509","bb507","digit 57 = true"),
        (550,"bb552","bb551","parsed true = false"),
        (562,"bb563","bb564","forceDecode true = true"),
        (565,"6: bb568","6: bb567","levelOK true false true 12 = true"),
        (593,"bb604","bb594",f'targets "unlz4" ["-f","a.lz4","b.lz4"] = some ({pair},none)'),
        (608,"bb609","bb611",'targets "lz4" ["-l","-12","--favor-decSpeed","stdin","stdout"] = some (["-"],some "-")'),
        (613,"bb614","bb615",'targets "lz4" ["-c","input","stdout"] = some (["input"],some "-")'),
        (618,"bb619","bb621",'targets "gzip" [] = some (["-"],none)'),
        (630,"bb631","bb634",'targets "gzip" ["-o","x","a","b"] = none'),
        (644,"bb645","bb647","workersOK true true = false"))
    verify(arch,out,"CompressionArgs",c,hits,extract,"compressRun",
           [("compressRun",*row) for row in cases])
    return hits
