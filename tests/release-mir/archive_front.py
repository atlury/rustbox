"""Read byte decision trees, formatting operands and input paths in rustbox-archive."""
import ast, json, re
from compose import require
from flow import edges
from launch_path import group, project, verify

NAMES = set("command startup combined contains limit err label worker input inputReader inputChunk version".split())


def literals(code, pc, accept, reject):
    # The compiler switches first on length, then on consecutive byte positions.
    # A final equality test may supply the Boolean at the join instead.
    found = []
    def walk(at, size=None, prefix=b""):
        if at in reject:
            return
        if at in accept:
            require(len(prefix),size)
            found.append(prefix.decode("ascii"))
            return
        block = code[at]
        term = block[-1]
        dest = edges(block)
        if len(dest)==1:
            k,n,b = re.findall(r"\[(\d+) of (\d+)\]; \w+ = Eq\(copy _\d+, const (\d+)_u8\);"," ".join(block))[-1]
            require((int(k),int(n)),(len(prefix),size))
            walk(dest[0],size,prefix+bytes([int(b)]))
            return
        tags = list(map(int,re.findall(r"(\d+): bb",term)))
        require(len(dest),len(tags)+1)
        if size is not None:
            k,n = re.search(r"\[(\d+) of (\d+)\]",term).groups()
            require((int(k),int(n)),(len(prefix),size))
            require(dest[-1] in reject,True)
        for tag,nxt in zip(tags,dest):
            if size is None:
                walk(nxt,tag)
            else:
                walk(nxt,size,prefix+bytes([tag]))
        walk(dest[-1])
    walk(pc)
    return json.dumps(sorted(found))


def extract(c):
    cmd,s,d,b = (c[k] for k in ("command","startup","combined","inputChunk"))
    def fmt(name,pc):
        literal, = re.findall(r'const (b".*?"),',c[name][pc][-1])
        return ast.literal_eval(literal)
    def before(name,pc):
        raw = fmt(name,pc)
        require((raw[0],raw[-2:]),(len(raw)-3,b"\xc0\x00"))
        return json.dumps(raw[1:-2].decode())
    def between(name):
        raw = fmt(name,3)
        require((raw[:2],raw[-2:]),(bytes([192,len(raw)-4]),b"\xc0\x00"))
        return json.dumps(raw[2:-2].decode())
    version = fmt("version",2)
    require((version[:2],version[-1]),(bytes([192,len(version)-3]),0))
    fd, = re.findall(r"const (\d+)_i32",c["version"][7][-1])
    width, = re.findall(r"const (\d+)_usize"," ".join(b[6]))
    def op(pc):
        name, = re.findall(r"as Ord>::(min|max)\(",b[pc][-1])
        return name
    def active(pc):
        return project(s,{30:"active",33:"active",36:"active",39:"known"},{},pc,
                       {2:".ordinary",29:".module",41:".inheritCpu"})
    require([active(27),active(28)],[active(26)]*2)
    return dict(wrappers=literals(cmd,8,{60},{9}),kmods=literals(cmd,61,{80},{62}),
        help=literals(cmd,83,{103},{82}),modules=literals(s,3,{26,27,28},{4}),
        archives=literals(d,75,{68},{7}),special=literals(d,78,{99},{79}),
        command=project(cmd,{3:"missing"},{},0,{6:".reject",8:".check",136:".direct"}),
        sub=project(cmd,{60:"wrapper"},{},60,
                        {61:"submodule",136:".direct"}),
        helpArg=project(cmd,{103:"help",108:"absent"},{},103,
                        {104:".help",110:".reject",109:"subtool"}),
        module=project(cmd,{80:"module",81:("one",1,0),103:"help",108:"absent"},{},80,
                       {83:"helpArg",104:".help",110:".reject",109:"subtool"}),
        tool=project(cmd,{130:"module",132:"known"},{},130,{135:".tool",133:".reject"}),
        startup=project(s,{1:"bad"},{},0,{2:".ordinary",3:"start"}),
        active=active(26),
        other=project(s,{39:"known"},{},4,{2:".ordinary",41:".inheritCpu"}),
        run=project(d,{2:"bad",69:"kmod",72:"known"},{},0,
                    {5:".reject",74:".modules",75:"route"}),
        status=project(d,{99:"special",102:"limit",110:"io"},{108:"diagnostic"},99,
                       {112:"[.fail]",114:"[.exitTwo]",116:"[.result]"}),
        limit=project(c["limit"],{1:"present"},{0:"env",4:"unbounded",5:"utf8",7:"parse",8:"validate"}),
        err=before("err",1),worker=before("worker",2),label=between("label"),contains=between("contains"),
        version=json.dumps(version[2:-1].decode()),fd=fd,
        input=project(c["input"],{1:"stdin",6:"bad",15:("zero",0,1),20:"closeErr"},
                      {3:"openFile",9:"fail",12:"stat",14:"useIfOk",17:"close",22:"fail",25:"result"}),
        reader=project(c["inputReader"],{},{0:"visit"}),
        width=width,held=op(1),fresh=op(23),
        chunk=project(b,{0:"cached",6:"large",9:"bad",11:("interrupt",4,0),17:"bad",
                       19:("interrupt",4,0),21:"bad"},
                      {4:"copy",5:"advance",8:"direct",10:"result",16:"refill",24:"fail",29:"copy",30:"advance"},
                      0,{13:"[.retry]",26:"[.retry]"}))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",len(NAMES),__name__,NAMES.__contains__)
    verify(arch,out,"ArchiveFront",c,hits,extract,"command",(
        ("command",3,"bb6","bb5","initial true = .reject"),
        ("command",60,"bb136","bb61","choose false .tool = .direct"),
        ("command",108,"bb110","bb109","resolve false false false true .tool = .reject"),
        ("command",132,"bb133","bb135","tool true false = .reject"),
        ("startup",1,"bb2","bb3","profile true .module = .ordinary"),
        ("startup",5,"105: bb6","104: bb6",'modules.contains "insmod" = true'),
        ("combined",72,"bb73","bb75","run false false true .archive = .modules"),
        ("combined",110,"bb112","bb111","status true true true = [.diagnostic,.fail]"),
        ("limit",1,"0: bb4","0: bb3","env false = [.env,.unbounded]"),
        ("input",15,"bb24","bb16","takeInput true false true false = [.stat,.useIfOk,.result]"),
        ("input",20,"bb22","bb21","takeInput false false false true = [.openFile,.stat,.useIfOk,.close,.fail]"),
        ("inputChunk",1,"::min(","::max(","buffered 7 2 = 2"),
        ("inputChunk",23,"::min(","::max(","fresh 1 2 = 1"),
        ("inputChunk",11,"bb13","bb10","chunk false true true true = [.direct,.retry]"),
        ("inputChunk",19,"bb26","bb18","chunk false false true true = [.refill,.retry]"),
        ("version",7,"1_i32","2_i32","(versionFd = 1)")))
    return hits
