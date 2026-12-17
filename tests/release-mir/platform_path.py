"""Selected effects and failure paths in the Linux init ABI."""
import re
from compose import require
from launch_path import group, project, verify
from values import bodies, instructions


def read(arch, files):
    path, = [p for p in files if p.name.startswith("rustbox_init_abi-")]
    text = path.read_text()
    code,hits = group(files,arch,"InitPlatform",45,__name__)
    signatures = {sigName:sig for (_,_,sig),(_,sigName) in hits.items()}
    for _,sig,body in bodies(text):
        for prefix, name in (("fs::metadata","follow"),("symlink_metadata","inspect")):
            if sig.startswith("fn "+prefix+"::{closure#0}::{closure#0}("):
                signatures[name] = sig
                code[name] = instructions(body)
    require(len(code),47)
    # Match each type constructed and passed by the outer function to
    # the body receiving that capture. The source spans are compiler IDs.
    for caller, callback in (("metadata","follow"),("linkMetadata","inspect"),
                             ("linkPublish","linkTarget"),("linkTarget","linkPath"),
                             ("mount","source"),("source","target"),("target","kind"),("kind","options")):
        closure = signatures[callback].split("_1: ")[1].split(", _2:")[0]
        require(closure.startswith("{closure@"),True)
        rows = [op for block in code[caller] for op in block]
        require(sum(" = "+closure+" {" in op for op in rows),1)
        require(sum(closure+">(move " in op for op in rows),1)
    return code,hits


def extract(c):
    # The original complete graphs fix the call arguments, result tags,
    # comparisons and field positions. Compile their actual successors.
    defs = []
    def emit(name, params, tests, effects, entry=0, stops=None, alias=None):
        body = project(c[name],tests,effects,entry,stops)
        args = f" ({params} : Bool)" if params else ""
        defs.append(f"def p_{alias or name}{args} : Trace := {body}")
    for label,inner in (("metadata","follow"),("linkMetadata","inspect")):
        body = c[inner]
        require(body[0][0], "_4 = no_retag copy (_1.0: &core::ffi::CStr);")
        require(body[0][-1], "_3 = CStr::as_ptr(move _4) -> [return: bb1, unwind unreachable];")
        require(body[1][-1], "_0 = "+("libc::stat" if inner=="follow" else "lstat")+
                "(move _3, move _2) -> [return: bb2, unwind unreachable];")
        emit(label,"",{}, {0:inner})
    emit("copy","openErr infoErr destErr statErr same truncateErr",
         {2:"openErr",8:"infoErr",18:"destErr",23:"statErr",31:"same",36:"truncateErr"},
         {0:"openSrc",4:"info",16:"openDst",19:"info",32:"same",34:"truncate",
          **{i:"fail" for i in (5,10,20,25,33,38)}},stops={37:"[.transfer]"})
    emit("copy","bad eof intr writeErr",{68:"bad",69:("eof",0,1),75:"writeErr",80:"intr"},
         {67:"read",73:"write",77:"fail",82:"fail"},67,
         {76:"[.retry]",83:"[.retry]",84:"[.permissions]",88:"[]"},"transfer")
    emit("linkPublish","invalid openErr",{12:"invalid",18:"openErr"},
         {14:"openDir",15:"fail",19:"target",20:"fail",22:"close"})
    emit("linkTarget","",{},{0:"name"})
    emit("linkPath","replace bad existsAlready",{0:"replace",8:"bad",10:"replace",14:"existsAlready"},
         {2:"unlink",6:"link",11:"ok",15:"ok",17:"fail"})
    emit("readLink","invalid negative full",{2:"invalid",4:"negative",9:("full",4096,0)},
         {5:"fail",7:"errno",10:"tooLong",13:"bytes"})
    emit("canonicalize","invalid resolved",{2:"invalid",4:"resolved"},{5:"fail",7:"errno",12:"bytes"})
    emit("mkdirAll","failed existsAlready directory missing parent empty nonroot recursiveErr",
         {16:"failed",21:"existsAlready",24:"directory",30:"missing",34:"parent",36:"empty",38:"nonroot",42:"recursiveErr"},
         {15:"mkdir",19:"ok",25:"ok",32:"fail",40:"recurse",44:"fail",62:"fail"},15,{43:"[.retry]"})
    emit("entryPath","",{},{0:"directory",2:"join"})
    emit("readDir","invalid nullPtr",{2:"invalid",7:"nullPtr"},{5:"fail",8:"errno",13:"stream"})
    emit("nextEntry","done nullPtr notDot notParent",{0:"done",6:"nullPtr",14:"notDot",16:"notParent"},
         {1:"stop",3:"clear",4:"readDir",7:"done errno",19:"entry"},stops={22:"[.retry]"})
    emit("removeTree","statErr link",{2:"statErr",7:"link"},{0:"inspect",5:"fail",8:"unlink",10:"recurse"})
    emit("remove","openErr nullPtr",{4:"openErr",10:"nullPtr"},{1:"openDir",6:"fdopen",7:"fail",12:"close",13:"fail"},
         stops={14:"[.guard]"})
    emit("remove","endOfDir bad removeErr",{18:"endOfDir",20:"bad",62:"removeErr",68:1},
         {16:"readDir",22:"fail",23:"close",59:"rmdir",63:"ok",64:"fail",73:"close"},15,{24:"[.entry]"},"dirEnd")
    emit("localSocket","socketErr binding failed stream listenErr",
         {21:"socketErr",22:"binding",32:"failed",33:"binding",36:"stream",40:"listenErr"},
         {19:"socket",23:"fail",25:"bind",26:"connect",37:"listen",44:"ok",46:"close fail"},19)
    emit("logListener","bad busy rejected refused statErr socket removeErr",
         {1:"bad",5:"busy",7:"rejected",11:"refused",14:1,17:"statErr",22:("socket",49152,0),29:"removeErr"},
         {0:"bind",6:"connect",15:"inspect",23:"unlink",30:"bind"})
    emit("tcpListener","v6 socketErr optionErr bindErr listenErr",
         {22:"v6",26:"socketErr",58:"socketErr",39:"optionErr",72:"optionErr",47:"bindErr",80:"bindErr",
          53:"listenErr",86:"listenErr"},
         {23:"inet6",24:"inet",28:"fail",60:"fail",36:"reuse",69:"reuse",44:"bind",77:"bind",
          48:"listen",81:"listen",54:"ok",87:"ok",91:"close fail",93:"close fail"},22)
    emit("nonblocking","getErr setErr",{3:"getErr",10:"setErr"},{0:"get",5:"set",6:"fail",11:"ok",12:"fail"})
    emit("timeouts","more bad",{3:"more",13:"bad"},{10:"timeout",15:"fail",17:"ok"},stops={14:"[.retry]"})
    emit("dhcpBind","invalid socketErr deviceErr broadcastErr bindErr flagErr",
         {2:"invalid",8:"socketErr",20:"deviceErr",27:"broadcastErr",35:"bindErr",40:"flagErr"},
         {4:"socket",5:"fail",10:"fail",17:"device",24:"broadcast",32:"bind",36:"flags",41:"ok",45:"close fail"})
    emit("broadcast","complete",{7:"complete"},{6:"send",8:"ok",10:"fail"})
    emit("receive","pollErr ready negative oversized wrongPort",{2:"pollErr",4:"ready",14:"negative",17:"oversized",19:"wrongPort"},
         {0:"poll",5:"fail",7:"zero",13:"recv",16:"fail",21:"zero",22:"bytes"})
    emit("status","exited",{1:"exited"},{3:"signal",4:"exitCode",6:"format",10:"format"})
    emit("wait","bad intr",{3:"bad",7:"intr"},{0:"dropInput",2:"wait",4:"result"},stops={11:"[.retry]"})
    emit("args","more",{3:"more"},{5:"arg",6:"stop"},stops={7:"[.retry]"})
    emit("cwd","",{},{1:"bytes",2:"dropDir",3:"install"})
    emit("capture","err spawnErr waitErr readErr",{3:"err",10:"spawnErr",12:"err",24:"waitErr",28:"readErr"},
         {4:"stderr",5:"stdout",8:"spawn",13:"fail",15:"stderr",17:"stdout",20:"read",21:"close",
          22:"wait",26:"fail",29:"ok",30:"fail"})
    def parent(count,alias):
        emit("spawn","bad intr",{172:"bad",174:count,183:"intr"},
             {168:"closeWriter",169:"dropHandles",171:"read",173:"kill",176:"wait",177:"ok",181:"fail",
              187:"wait",190:"fail"},168,{191:"[.retry]",192:"[]"},alias)
    for count,alias in ((0,"spawn"),(4,"childError"),(2,"shortRead")):
        parent(count,alias)
    emit("mapFd","socket three",{1:"socket",2:("three",3,4)},{3:"collision",6:"checkNotify"})
    for err in (2,20,13,5):
        emit("launchChild","more",{38:"more",46:err},{40:"saved",44:"exec",47:"fail",48:"denied"},
             37,{50:"[.retry]"},"search"+str(err))
    emit("envVar","invalid missing",{2:"invalid",7:"missing"},{5:"fail",8:"absent",11:"utf8"})
    emit("credentials","groupsErr gidErr uidErr",{4:"groupsErr",11:"gidErr",17:"uidErr"},
         {1:"groups",6:"gid",7:"fail",12:"uid",13:"fail",18:"ok",19:"fail"})
    emit("peer","bad mismatch",{4:"bad",6:"mismatch"},{1:"peer",7:"fail",10:"fail",11:"ok"})
    for n,event in (("mount","source"),("source","target"),("target","kind")):
        emit(n,"",{},{0:event})
    emit("kind","present empty",{0:"present",3:"empty"},{5:"options",9:"nullData",10:"mount"})
    emit("options","",{},{0:"source",1:"target",2:"kind",3:"options",5:"mount"})
    emit("fill","empty negative intr",{2:"empty",7:"negative",11:"intr"},
         {3:"ok",6:"random",13:"fail",14:"advance"},stops={15:"[.retry]",16:"[.retry]"})
    emit("clock","failed nullPtr",{3:("failed",2**64-1,0),8:"nullPtr"},{2:"time",6:"localTime",10:"absent",11:"init",12:"clamp"})
    emit("attach","bad tty flags stdinErr stdoutErr stderrErr extra",
         {5:"bad",10:"tty",16:"flags",22:"stdinErr",27:"stdoutErr",32:"stderrErr",33:"extra"},
         {3:"openTty",8:"fail",11:"close fail",17:"set",19:"ioctl",20:"stdin",23:"stdout",24:"fail",28:"stderr",
          29:"fail",34:"fail",36:"close",40:"foreground",41:"ok"})
    emit("forkResult","child positive",{1:("child",0,1),4:"positive"},
         {0:"fork",2:"kill",5:"pid",6:"kill",8:"absent"},stops={3:"[.exit]"})
    emit("prepare","socket notify conflict three dupErr notifyErr",{33:"socket",34:"notify",35:"conflict",38:"dupErr",
         42:("three",3,4),45:"notifyErr"},{36:"saveSocket",40:"fail",43:"saveNotify",47:"fail"},33,{50:"[.ready]"})
    emit("loginTerminal","getErr speedErr setErr",{28:"getErr",34:"speedErr",40:"setErr"},
         {25:"get",29:"speed",30:"fail",35:"set",36:"fail",41:"ok",42:"fail"},24)
    emit("execLogin","invalid bad",{2:"invalid",8:"bad"},{0:"path",4:"name",5:"fail",10:"fail",18:"exec",19:"errno"})
    def mask(name,pc,op):
        value, = re.findall(op+r"\(copy _[0-9]+, const (-?[0-9]+)_i32\)", " ".join(c[name][pc]))
        return str(int(value) % 2**32)
    return {"defs":"\n".join(defs), "setMask":mask("nonblocking",5,"BitOr"), "clearMask":mask("attach",17,"BitAnd")}


def validate(arch,files,out):
    c,hits = read(arch,files)
    verify(arch,out,"PlatformPath",c,hits,extract,"metadata",(
        ("copy",31,"otherwise: bb32","otherwise: bb34",
         ".truncate ∉ p_copy false false false false true false"),
        ("linkPath",14,"otherwise: bb15","otherwise: bb16","p_linkPath false true true = [.link,.ok]"),
        ("readLink",9,"4096: bb10","4096: bb12","p_readLink false false true = [.tooLong]"),
        ("removeTree",7,"otherwise: bb8","otherwise: bb10","p_removeTree false true = [.inspect,.unlink]"),
        ("nonblocking",3,"1: bb6","1: bb5","p_nonblocking true false = [.get,.fail]"),
        ("wait",7,"otherwise: bb8","otherwise: bb9","p_wait true true = [.dropInput,.wait,.retry]"),
        ("capture",12,"0: bb17","0: bb15","p_capture false false false false = [.stdout,.spawn,.stdout,.read,.close,.wait,.ok]"),
        ("spawn",174,"4: bb176","4: bb177","p_childError false false = [.closeWriter,.dropHandles,.read,.wait,.fail]"),
        ("credentials",11,"1: bb13","1: bb12","p_credentials false true false = [.groups,.gid,.fail]"),
        ("prepare",42,"3: bb43","3: bb49","p_prepare true true false true false false = [.saveNotify,.ready]"),
        ("receive",19,"otherwise: bb20","otherwise: bb22","p_receive false true false false true = [.poll,.recv,.zero]"),
        ("peer",6,"otherwise: bb9","otherwise: bb11","p_peer false true = [.peer,.fail]")))
    return hits
