"""Project archive creation and the name, tree and member iterator transitions."""
import re
from compose import require
from launch_path import group, project, verify

KEYS = set("""archiveRun action selected write verbose initramfs tree create createBody createWalk
    createData createEnd operands argList sources walk childOrder readNames nameEntry member directory""".split())


def extract(c):
    def path(name,tests,events,start=0,stops=None):
        return project(c[name],tests,events,start,stops)
    op, = re.findall(r"(\w+)\(copy \(\*_7\), move _3\)",c["createData"][0][0])
    require(path("createData",{},{0:"send"}),"(.send :: [])")
    stdin, = re.findall(r'const b"(.)" as',c["readNames"][1][0])
    return dict(
        route=path("archiveRun",{747:("missing",0,1),750:("pass",112,0),752:("creating",99,0),
            753:("single",1,0),756:"named",758:"stdout",767:"mismatch",770:"stdout",
            771:"strip",773:"autoFmt"},{749:"fail",760:"fail",761:"root",763:"unpack",766:"unpack",
            769:"fail",775:"fail",776:"detect",778:"create"},747,{799:"[]"}),
        action=path("action",{0:"prior",1:"different",2:"cpio"},
            {8:"list",10:"fail",13:"set"},0,{3:"(if prevT then @listing@ else if prevX then @extracting@ else @other@)"}),
        listing=path("action",{3:116,7:"nextX"},{8:"list",10:"fail"},3),
        extracting=path("action",{3:120,7:"nextT"},{8:"list",10:"fail"},3),
        other=path("action",{3:0},{10:"fail"},3),
        select=path("selected",{9:"cpio",11:"zip",16:"exact",21:"(if cpio || zip then glob else child)"},
            {12:"pattern",13:"trim",18:"boundary",22:"mark"},9,{6:"[.next]"}),
        write=path("write",{1:"(used + n > 32768)",4:"bad",10:"(n ≥ 32768)"},
            {2:"flush",7:"fail",11:"direct",13:"buffer"}),
        verbose=path("verbose",{39:"bad .name",43:"empty",46:"hard",51:"bad .separator",57:"bad .target"},
            {37:"name",41:"fail",47:"hard",48:"arrow",49:"separator",53:"fail",55:"target",59:"fail",61:"newline"},37),
        image=path("initramfs",{126:"absent"},{127:"trim",128:"fail",130:"create"},124),
        tree=path("tree",{31:"(count ≥ 1000000)",33:"(bytes > 67108864)",43:"bad",44:("dir",16384,0)},
            {28:"join",36:"fail",40:"stat",45:"fail",49:"queue",53:"push"},25,{23:"[.next]"}),
        prepare=path("create",{38:"pipe",47:"bad .prepare",48:"img",53:"bad .tree"},
            {41:"dest",45:"prepare",49:"fail",51:"tree",55:"fail"},37,{58:"[.validate]",115:"[]"}),
        create=path("create",{58:"console",62:"dev",67:"present",74:"bad",75:("dir",16384,0),85:"pipe"},
            {71:"stat",76:"fail",81:"fail",87:"old",93:"output"},58,{94:"[]",103:"[]"}),
        body=path("createBody",{4:"bad .stat",10:"zip",15:"bad .walk",20:"bad .finish",29:"bad .encode"},
            {1:"stat",7:"fail",13:"walk",16:"finish",17:"fail",21:"flush",22:"fail",27:"encode",31:"fail",33:"flush"}),
        complete=path("createWalk",{3:"bad .walk",5:"cpio",8:"console",14:"bad .console",
            21:"bad .cpio",27:"bad .tar"},{1:"walk",6:"fail",12:"console",16:"fail",
            19:"cpio",23:"fail",25:"tar",29:"fail",31:"pad",33:"send"}),
        count={"Add":"+","Sub":"-"}[op],
        emit=path("createEnd",{0:"cpio"},{1:"cpio",3:"tar"}),
        operands=path("operands",{0:"cpio",7:"nul",12:"bad"},{4:"args",8:"nul",9:"newline",10:"input",14:"ok",15:"fail"}),
        args=path("argList",{1:"(count ≥ 1000000)",3:"(bytes > 67108864)"},{6:"fail",8:"push"}),
        sources=path("sources",{10:"absolute",16:"covered"},{6:"dot",11:"absolute",20:"insert"},6,{3:"[.next]"}),
        walk=path("walk",{45:"more",53:"bad",58:"output",61:"old",63:"explicit"},
            {44:"pop",50:"stat",55:"fail",65:"fail"},44,{67:"[.visit]",235:"[.done]",237:"[.skip]"}),
        links=path("walk",{241:"remaining"},{243:"fail",244:"ok"},240),
        kids=path("walk",{89:"dir",90:"recursive",95:"bad"},{92:"read",97:"fail",99:"sort",101:"reverse"},
            88,{104:"[.next]",115:"[.done]"}),
        child=path("walk",{105:"more"},{109:"join",110:"push"},105,{104:"[.next]",115:"[.done]"}),
        stable=path("childOrder",{2:"changed",4:"resized"},{6:"fail",8:"visit"}),
        stdin=str(ord(stdin)),
        input=path("readNames",{},{0:"newBuf",1:"input",2:"release"}),
        read=path("nameEntry",{3:"bad",5:("eof",0,1),9:"empty",14:"failed"},
            {1:"read",6:"fail",12:"emit",16:"fail",18:"ok"},1,{22:"[.next]"}),
        byte=path("nameEntry",{24:"delim",27:"empty",32:"bad",38:"full",40:("nul",0,1)},
            {30:"emit",33:"clear",34:"fail",42:"fail",43:"push"},24,{22:"[.next]"}),
        start=path("member",{1:"absolute",4:"nul"},{6:"fail",8:"split"},0,{11:"[.next]"}),
        part=path("member",{14:("empty",0,1),17:("two",2,0),18:("dot",46,0),19:("dot2",46,0),
            16:"strip",25:("one",1,0),21:("dot",46,0),26:"first"},
            {23:"fail",24:"strip",28:"slash",30:"append"},14,{11:"[.next]"}),
        mkdir=path("directory",{1:"bad",3:("present",17,0),8:"dir"},
            {0:"mkdir",5:"stat",6:"newDir",9:"existing",12:"fail"}))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",21,__name__,KEYS.__contains__)
    lib, = [f for f in files if f.name.startswith("rustbox_archive-")]
    text = lib.read_text()
    # Check split and promoted comparison constants outside the group.
    require(re.findall(r"fn archives::member::\{closure#0\}[^\n]+(?:[^\n]*\n){2,12}"
        r"        _3 = copy \(\*_2\);\s+_0 = Eq\(copy _3, const (\d+)_u8\);",text),["47"])
    for key,val in (("archives::member","const 0_u8"),("verbose_to","HardLink")):
        require(re.findall("const "+key+r"::promoted\[0\]:[^\n]+\{\s+let[^{}]+bb0: \{\s+_1 = (.+);",text),[val])
    for name,i in (("createData",0),("readNames",1)):
        c[name][i] = [" ".join(c[name][i])]
    verify(arch,out,"ArchCreate",c,hits,extract,"archiveRun",(
        ("archiveRun",767,"bb768","bb770","route false false true false false false true false false = [.fail]"),
        ("action",2,"bb9","bb3","setOp true true false true false false true = [.fail]"),
        ("selected",21,"bb23","bb22","pick false false false false false = [.trim,.boundary,.next]"),
        ("write",4,"bb7","bb6","buffered 32768 1 true = [.flush,.fail]"),
        ("verbose",57,"bb59","bb58","display false true (· == .target) = [.name,.hard,.separator,.target,.fail]"),
        ("initramfs",126,"bb128","bb127","image true = [.fail]"),
        ("tree",43,"bb45","bb44","treeStep 1 2 true false = [.join,.stat,.fail]"),
        ("create",47,"bb49","bb48","setup true true (· == .prepare) = [.prepare,.fail]"),
        ("create",67,"bb68","bb69","gate true true true false true true = [.fail]"),
        ("createBody",20,"bb22","bb21","writer true (· == .finish) = [.stat,.walk,.finish,.fail]"),
        ("createWalk",21,"bb23","bb22","complete true false (· == .cpio) = [.walk,.cpio,.fail]"),
        ("createData",0,"Add(","Sub(","counted 5 3 = 8"),
        ("createEnd",0,"bb3","bb1","emit false = [.tar]"),
        ("operands",7,"bb8","bb9","names true true false = [.nul,.input,.ok]"),
        ("argList",1,"bb2","bb3","accept 1000000 5 = [.fail]"),
        ("sources",16,"bb17","bb18","roots true true = [.dot,.absolute,.next]"),
        ("walk",61,"bb62","bb67","inspect true false false true true = [.pop,.stat,.fail]"),
        ("walk",241,"bb242","bb244","links true = [.fail]"),
        ("walk",105,"bb106","bb107","child true = [.join,.push,.next]"),
        ("childOrder",4,"bb5","bb8","recheck false true = [.fail]"),
        ("readNames",1,'b"-"','b"."',"stdin = 45"),
        ("nameEntry",32,"bb34","bb33","byte true false true false false = [.emit,.fail]"),
        ("member",19,"bb22","bb16","part false true true true true false true = [.fail]"),
        ("directory",8,"bb10","bb9","ensure true true false = [.mkdir,.stat,.fail]")))
    return hits
