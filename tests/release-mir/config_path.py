"""Compile init-core decisions into observable paths under callee contracts."""
import re
from compose import require
from launch_path import project, read, verify


def option_table(code):
    """Recover all accepted fstab byte strings and both masks. Every other
    byte at every depth must reach the opaque data path."""
    def walk(pc, length=None, word=""):
        if pc == 8:
            return
        if length == len(word):
            row = " ".join(code[pc])
            masks = re.findall(r"_2[56] = const (\d+)_u64;",row)
            if masks:
                require((len(masks),code[pc][-1]),(2,"goto -> bb219;"))
                effect = "flags "+ " ".join(masks)
            else:
                effect = {184:"disableUser",186:"failure",187:"automatic",220:"skip"}[pc]
            yield word, effect
            return
        term = code[pc][-1]
        subject = "copy _10" if length is None else f"copy (*_9)[{len(word)} of {length}]"
        require(term.startswith("switchInt("+subject+")"),True)
        for tag,target in re.findall(r"(\d+|otherwise): bb(\d+)",term):
            target = int(target)
            if tag=="otherwise":
                if length is None:
                    yield from walk(target)
                else:
                    require(target,8)
            elif length is None:
                yield from walk(target,int(tag))
            else:
                yield from walk(target,length,word+chr(int(tag)))
    return "["+",".join(f'("{w}",.{v})' for w,v in sorted(walk(6)))+"]"


def extract(c):
    def p(name, tests, effects, entry=0, stops=None):
        return project(c[name], tests, effects, entry, stops)
    def ok(test):
        return test, 0, 1
    def const(name, pattern):
        return [x for block in c[name] for op in block for x in re.findall(pattern,op)]
    def nums(name, pattern):
        return "["+",".join(const(name,pattern))+"]"
    nxt = "[.next]"
    out = dict(
        mounts=option_table(c["fstab"]),
        valid=p("validName",{2:"size",5:"lower",9:"toZ",6:"upper",8:"toCapZ",7:"under"},
                {14:"reject",15:"allBytes"}),
        ids=p("ids",{6:"more",14:ok("valid")},{9:"ok",15:"insert",16:"error"},6,{5:nxt}),
        member=p("member",{4:ok("found"),13:"listed",20:"nonempty"},
                 {7:"error",21:"comma",22:"add",24:"add",26:"ok"}),
        free=p("freeId",{3:"badUser",10:"badPrimary",17:"badGroup"},
               {1:"uid",6:"error",8:"primary",12:"error",15:"gid",19:"error"},0,{23:nxt}),
        allocate=p("freeId",{24:"more"},{25:"insert",29:"find"},24,{23:nxt}),
        limits=nums("freeId",r"const (\d+)_u32"),
        system=nums("systemId",r"const (\d+)_u32"),
        plan=p("plan",{141:"more",144:"absolute",147:"invalid"}, {150:"error"},141,{140:nxt,143:"[.done]"}),
        groups=p("groups",{7:"more",14:"name",15:"passwd",16:"gid",18:ok("valid"),
                 22:"different",25:"listed",28:"seen"},{10:"done",30:"add"},7,{6:nxt}),
        append=p("append",{1:"empty",5:"newline"},{7:"newline",10:"add"}),
        range=p("cronField",{54:"small",57:"large",58:"reversed"},{60:"error"},54,{63:"[.ok]"}),
        advance=p("cronField",{64:"fits",66:"within"},{63:"bit"},63,{67:nxt,65:"[.done]"}),
        fields=p("fiveFields",{3:"minBad",10:"hourBad",16:"dayBad",22:"monthBad",28:"weekBad"},
                 {1:"minute",8:"hour",14:"day",20:"month",26:"week",37:"ok",
                  6:"error",12:"error",18:"error",24:"error",30:"error"}),
        matches=p("cronMatch",{1:"month",2:"nonzero",5:"late",7:"badH",8:"badM",9:"badW"},
                  {10:"reject"},0,{11:"[.check]"}),
        masked=p("cronMatch",{11:"minute",12:"hour",14:"month"},{15:"dayCheck",18:"reject"},11),
        future=p("nextAfter",{2:"badDiv",8:"badInc",13:"badYear"},{0:"divide",4:"increment",9:"civil",
                   5:"reject",10:"reject",15:"reject"},0,{17:"[.search]"}),
        minutes=p("nextAfter",{54:"found",55:"carry",63:"negative"},{55:"hour",56:"day",59:"scan",
                  64:"reject",67:"ok"},54,{71:nxt}),
        octal=p("decode",{3:"more",4:("escape",92,0),5:"space",6:"loA",12:"hiA",7:"loB",11:"hiB",
                8:"loC",10:"hiC"},{15:"decoded",17:"literal",20:"done"},3,{2:nxt}),
        options=p("fstab",{212:"empty"},{214:"comma",216:"decode",217:"extend"},212,{220:nxt}),
        bind=p("validate",{1:"bind",2:"remount",3:"extra",6:"empty"},{9:"error",11:"ok"}),
        source=p("sourcePath",{41:("empty",0,1),43:("one",1,0),45:("two",2,0),46:("firstDot",46,0),
                 49:"lastDot",51:"slash"},{52:"error",53:"join"},41),
        records=p("entries",{},{0:"split",1:"trim",2:"filter",3:"parse"}),
        units=p("units",{},{0:"services",1:"timers"}),
        overlay=p("apply",{3:"more",9:"disabled",14:"existsOld"},
                  {16:"replace",17:"add",6:"done"},3,{2:nxt}),
        signal=p("signal",{2:"empty"},{0:"trim",3:"reject"},0,{4:"[.search]"}),
        number=p("signal",{},{5:"parse",40:"ok",41:"filter"},5),
        rank=p("rank",{6:"sysinit",5:"boot"},{1:"other",2:"early",4:"boot"}),
        promote=p("promote",{33:"more",35:"different",38:"later"},{40:"replace push"},33,
                  {32:nxt,22:"[.done]"}),
        defaults="["+",".join('"'+s+'"' for s in const("defaults",r'const "([^"]+)"'))+"]",
        flush=p("parse",{384:"timer",389:"service"},{385:"timers",390:"services",393:"filter",394:"done"},384),
        names=p("configNames",{2:"valid"},{3:"keep",6:"warn",7:"reject"}),
        endArgs=p("argv",{36:"single",37:"double",38:"started"},{40:"error",41:"add",42:"ok",43:"ok"},36),
        suffix=nums("duration",r"_31 = const (\d+)_u64"),
        duration=p("duration",{4:"empty"},{7:"reject",22:"parse",24:"filter",25:"scale",26:"seconds"}))
    for key in ("backupLimit","restartDelay","maxDelay"):
        value, = const(key,r"_0 = const (\d+)_")
        out[key] = p(key,{},{2:"warn",3:"fallback"}).replace(".fallback","(.fallback "+value+")")
    for label,tag in (("single",39),("double",34),("escape",92),("plain",0)):
        out[label] = p("argv",{6:tag,8:"sq",9:"sq",10:"dq",17:"another",
            22:"space" if tag==0 else 0,23:"sq",25:"dq",27:"started"},
            {12:"single",14:"double",18:"escaped",20:"literal",29:"literal",31:"add"},6,{35:nxt})
    return out


def validate(arch, files, out):
    c,family = read(files,"InitConfig",30,None)
    hits = {k:("config_path",name) for k,(_,name) in family.items()}
    verify(arch,out,"ConfigPath",c,hits,extract,"validName",(
        ("validName",2,"0: bb13","0: bb3","user false true true false false false = [.reject]"),
        ("ids",14,"1: bb16","1: bb15","idStep true false = [.error]"),
        ("member",13,"otherwise: bb14","otherwise: bb15","addMember true true true = [.ok]"),
        ("freeId",10,"1: bb12","1: bb11","sources false true false = [.uid,.primary,.error]"),
        ("plan",147,"0: bb151","0: bb149","planPath true true false = [.next]"),
        ("groups",28,"0: bb30","0: bb29","groupStep true true true true true true true false = [.add,.next]"),
        ("append",5,"0: bb7","0: bb6","appendRow false false = [.newline,.add]"),
        ("cronField",58,"otherwise: bb60","otherwise: bb59","interval false false true = [.error]"),
        ("fiveFields",10,"1: bb12","1: bb11","fields false true false false false = [.minute,.hour,.error]"),
        ("cronMatch",9,"otherwise: bb10","otherwise: bb11","validTime true true false false false true = [.reject]"),
        ("nextAfter",55,"otherwise: bb56","otherwise: bb57","minutes false true false = [.hour,.day,.next]"),
        ("decode",12,"0: bb17","0: bb7","octal true true true true false true true true true = [.literal,.next]"),
        ("fstab",78,"111: bb209","111: bb208","mountTable = mountSpec"),
        ("fstab",212,"0: bb214","0: bb213","options false = [.comma,.decode,.extend,.next]"),
        ("validate",6,"0: bb8","0: bb7","checkBind true false false false = [.error]"),
        ("sourcePath",51,"otherwise: bb52","otherwise: bb53","identifier false false false false false true = [.error]"),
        ("entries",1,"bb2","bb3","records = [.split,.trim,.filter,.parse]"),
        ("units",0,"bb1","bb2","sections = [.services,.timers]"),
        ("apply",14,"1: bb15","1: bb17","overlay true false true = [.replace,.next]"),
        ("signal",2,"otherwise: bb3","otherwise: bb4","lookupSignal true = [.trim,.reject]"),
        ("rank",6,"otherwise: bb2","otherwise: bb1","level true false = [.early]"),
        ("promote",38,"0: bb42","0: bb39","logger true false false = [.next]"),
        ("parse",389,"1: bb390","1: bb392","flush false true = [.services,.filter,.done]"),
        ("configNames",2,"0: bb4","0: bb3","names false = [.warn,.reject]"),
        ("argv",36,"otherwise: bb39","otherwise: bb37","finish true false false = [.error]"),
        ("duration",4,"1: bb7","1: bb6","seconds true = [.reject]")))
    return hits
