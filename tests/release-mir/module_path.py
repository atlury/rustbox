"""Kmod read, dependency and action decisions projected from the release."""
import re
from launch_path import group, project, verify
from compose import require

KEYS = frozenset("""readModule moduleData moduleChunk moduleParse fields root lsmod lookup aliases info modinfo scan acyclic closureOrder depmod moduleSort moduleAlias active matchActive validPath component parameters manage manageEach""".split())


def options(code):
    # Enumerate every true path of the length/byte discriminator. Reject
    # incomplete words, unchecked offsets and non-rejecting wildcard edges.
    words = []
    def walk(pc,n,b):
        line = " ".join(code[pc])
        if "const false" in line:
            return
        if "PtrMetadata" in line:
            require(n,None)
            for length,dest in re.findall(r"(\d+): bb(\d+)",line):
                walk(int(dest),int(length),b)
            walk(int(re.search(r"otherwise: bb(\d+)",line)[1]),None,b)
            return
        if "const true" not in line:
            require(re.findall(r"\[(\d+) of (\d+)\]",line),[(str(len(b)),str(n))])
            if "switchInt" in line:
                require("otherwise: bb1]" in line,True)
                for byte,dest in re.findall(r"(\d+): bb(\d+)",line):
                    walk(int(dest),n,b+bytes([int(byte)]))
                return
            b += bytes([int(re.search(r"Eq\(copy _\d+, const (\d+)_u8",line)[1])])
        require(len(b),n)
        words.append(b.decode("ascii"))
    walk(0,None,b"")
    return str(sorted(words)).replace("'",'"')


def extract(c):
    def path(key,tests,events,start=0,stops=None):
        return project(c[key],tests,events,start,stops)
    def limit(key,pc):
        return re.search(r"const (\d+)_usize"," ".join(c[key][pc]))[1]
    def elf(tag):
        return path("moduleParse",{3:"bad",5:"rel",9:tag,16:"sectionErr",21:"absent",
                     27:"dataErr",31:"compressed",34:"nul",38:"named"},
                    {6:"error",12:"error",18:"error",23:"error",29:"error",39:"ok",41:"error"})
    return dict(
        read=path("readModule",{4:"bad"},{1:"input",2:"mapErr",6:"ok",7:"error"}),
        data=path("moduleData",{0:("regular",32768,0),1:"positive",5:"object",14:"bad"},
                  {2:"hint",4:"zero",9:"decode",12:"collect",17:"error",19:"save"}),
        chunk=path("moduleChunk",{0:"plain",6:"bad"},{2:"double",4:"collect",9:"error",11:"save"}),
        idxLimit=limit("moduleData",12),objLimit=limit("moduleChunk",4),
        arm=elf(183),intel=elf(62),other=elf(0),
        fields=path("fields",{},{0:"split",1:"filterMap"}),
        item=path("fieldItem",{3:"absent"},{1:"position",5:"key",6:"skip",8:"value"}),
        nul=limit_byte(c["fieldSep"]),equal=limit_byte(c["fieldEq"]),
        root=path("root",{0:"explicit",5:"bad",12:"empty",14:"one",17:("two",2,0),
                  18:("dot",46,0),20:"lastDot",22:"slash",27:"absolute"},
                  {2:"uname",8:"error",24:"error",28:"standard",30:"base",33:"join"}),
        row=path("lsmod",{34:"more",39:"a",44:"b",49:"c",54:"d",63:"users"},
                 {41:"error",46:"error",51:"error",56:"error",61:"format",66:"users",69:"line",71:"write"},
                 34,{33:"[.again]"}),
        lookup=path("lookup",{3:"found",6:"valid",9:"deps"},{5:"missing",10:"ok",12:"error"}),
        alias=path("aliases",{5:"more",11:"skip",16:"noPattern",21:"hit",26:"noTarget",
                   31:"extra",36:"bad",41:"absent",46:"seen",52:"empty"},
                   {18:"error",28:"error",32:"error",38:"error",43:"error",48:"save",53:"error",55:"ok"},
                   5,{4:"[.again]"}),
        info=path("info",{21:"more",22:"selected",25:"different"},{28:"key",35:"value",36:"line",38:"write"},
                  21,{20:"[.again]"}),
        modinfo=path("modinfo",{152:"byName",156:"indexErr",161:"nameErr",166:"bad",171:"missing"},
                     {158:"error",163:"error",162:"lookup",168:"error",173:"error",176:"join"},
                     152,{178:"[.info]",185:"[.info]"}),
        maxScan=re.search(r"Gt\(move _35, const (\d+)_i32", " ".join(c["scan"][25]))[1],
        scan=path("scan",{25:"over",29:("link",10,0)},{27:"error"},25,{30:"[.skip]",31:"[.classify]"}),
        accept=path("scan",{76:"moduleName",79:"invalid",83:"space"},{85:"error",87:"save"},
                    73,{23:"[.again]"}),
        dag=path("acyclic",{14:"more",15:"exit",19:"gray",23:"(!white)"},
                 {17:"black",20:"error",25:"gray push",29:"reverse",31:"extend"},14,{13:"[.again]",4:"[.next]"}),
        order=path("closureOrder",{9:"more",10:"exit",11:"different",15:"fresh"},
                   {12:"emit",17:"mark push",21:"reverse",23:"extend",29:"reverse"},9,{8:"[.again]"}),
        gate=path("depmod",{539:"bad"},{537:"check",541:"error"},537,{540:"[.build]"}),
        publish=path("depmod",{581:"more",586:"failed"},{584:"publish",588:"error",591:"ok"},
                     581,{580:"[.again]"}),
        symbol=path("moduleSort",{6:("free",4294967295,0),9:"hashEq",11:"same"},
                    {7:"missing",10:"compare",12:"ok",14:"advance"},6,{5:"[.again]"}),
        message=path("moduleAlias",{},{0:"index",1:"consumer",2:"dependency",4:"format"}),
        separator=re.search(r"\\x07([^\\]+)\\xc0"," ".join(c["moduleAlias"][3]))[1],
        active=path("active",{1:"empty"},{2:"no",4:"any",5:"invert"}),
        switches=options(c["matchActive"]),
        valid=path("validPath",{2:"hasStem"},{4:"no",5:"any",6:"invert"}),
        component=path("component",{5:"empty",4:"dot"},{3:"parent",6:"yes"}),
        arg=path("parameters",{8:"empty",10:"dash",13:"quoted",17:"first",23:"space",28:"missing"},
                 {14:"error",19:"separator",30:"error",32:"key",33:"quote",35:"value",36:"quote",38:"raw"},
                 8,{3:"[.again]"}),
        manage=path("manage",{166:"resolve",167:"remove",169:"extra",174:"dry",176:"enabled",
                    178:"custom",181:"release",186:"dry",188:"remove"},
                    {171:"error",183:"error",187:"inspect",189:"unload",190:"insert"},166,{192:"[]"}),
        remove=path("manage",{217:"empty",222:"valid",223:"verbose",234:"bad",
                    239:"dry",244:"failed"},{225:"error",232:"write",236:"error",
                    241:"unload",246:"error"},217,{207:"[.again]"}),
        each=path("manageEach",{31:"dry",35:"failed",36:("already",17,0),38:"single"},
                  {34:"insert",42:"error",44:"ok"},31))


def limit_byte(code):
    return re.search(r"_0 = Eq\(copy _3, const (\d+)_u8\)"," ".join(code[0]))[1]


def validate(arch,files,out):
    from values import bodies,instructions
    c,hits = group(files,arch,"ArchiveTools",len(KEYS),__name__,KEYS.__contains__)
    archive, = [p for p in files if p.name.startswith("rustbox_archive-")]
    helpers = [instructions(b) for _,sig,b in bodies(archive.read_text()) if sig.startswith("fn fields::")]
    c["fieldSep"],c["fieldItem"],c["fieldEq"] = helpers
    require(c["fieldItem"][5][1],"_11 = RangeTo::<usize> { end: copy _8 };")
    require(c["fieldItem"][8][:2],["_14 = Add(copy _8, const 1_usize);",
                                   "_13 = core::ops::RangeFrom::<usize> { start: move _14 };"])
    verify(arch,out,"ModulePath",c,hits,extract,"readModule",(
        ("readModule",4,"1: bb7","1: bb6","read true = [.input,.mapErr,.error]"),
        ("moduleData",5,"0: bb12","0: bb6","data false false false false = [.zero,.collect,.save]"),
        ("moduleChunk",6,"1: bb9","1: bb8","chunk true true = [.collect,.error]"),
        ("moduleParse",34,"0: bb36","0: bb35","parse 62 false true false false false false false true = [.error]"),
        ("fields",0,"bb1","bb2","parser = [.split,.filterMap]"),
        ("fieldItem",3,"1: bb6","1: bb5","item true = [.position,.skip]"),
        ("root",22,"otherwise: bb23","otherwise: bb26","dir true false false false false false false true false = [.error]"),
        ("lsmod",54,"1: bb56","1: bb55","row true false false false true false = [.error]"),
        ("lookup",9,"0: bb11","0: bb10","find true true false = [.error]"),
        ("aliases",46,"otherwise: bb47","otherwise: bb48",
         "aliasStep true false false true false false false false true false = [.again]"),
        ("info",25,"otherwise: bb26","otherwise: bb27","display true true true = [.again]"),
        ("modinfo",152,"0: bb185","0: bb153","route false true false false false = [.info]"),
        ("scan",29,"10: bb30","10: bb31","entry false true = [.skip]"),
        ("acyclic",19,"1: bb20","1: bb22","visit true false true false = [.error]"),
        ("closureOrder",11,"0: bb13","0: bb12","finish true true false true = [.again]"),
        ("depmod",539,"1: bb541","1: bb540","gate true = [.check,.error]"),
        ("depmod",586,"1: bb588","1: bb587","publish true true = [.publish,.error]"),
        ("moduleSort",11,"0: bb13","0: bb12","symbol false true false = [.compare,.advance,.again]"),
        ("moduleAlias",1,"bb2","bb3","message = [.index,.consumer,.dependency,.format]"),
        ("active",1,"otherwise: bb2","otherwise: bb3","enabled true = [.no]"),
        ("matchActive",3,"110: bb58","110: bb1","switches.contains \"-n\" = true"),
        ("validPath",2,"0: bb4","0: bb3","valid false = [.no]"),
        ("component",4,"otherwise: bb6","otherwise: bb2","part false true = [.yes]"),
        ("parameters",13,"otherwise: bb14","otherwise: bb16","arg false false true true false false = [.error]"),
        ("manage",178,"otherwise: bb179","otherwise: bb180",
         "job false false false false true true false = [.error]"),
        ("manage",239,"otherwise: bb248","otherwise: bb240","remove false true false false true false = [.again]"),
        ("manageEach",31,"otherwise: bb44","otherwise: bb32","each true false false false = [.ok]")))
    return hits
