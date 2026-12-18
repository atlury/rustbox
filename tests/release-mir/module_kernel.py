"""Compose the file reader with the two Linux kmod ABI call sites."""
import re
import file_ops
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify
from values import instructions


def helpers(mir,arch):
    # Reuse the path reader's typed translation without requiring prebuilt Lean.
    def blocks(text,pattern):
        body, = re.findall(r"^fn "+pattern+r" \{\n(.*?)^\}",text,re.M|re.S)
        return {"bb"+str(i):block for i,block in enumerate(instructions(body))}
    def method(name):
        code = blocks(mir,file_ops.impl+name+r"\(_1: &Files<'_>, [^\n]+\) -> Result<Fd, i32>")
        if name == "data":
            file_ops.check_pin_search(mir,blocks,code)
        return file_ops.translate(name,code,[],arch)
    require(blocks(mir,r"errno\(\) -> i32"),{
        "bb0":["_1 = __errno_location() -> [return: bb1, unwind unreachable];"],
        "bb1":["_0 = copy (*_1);","return;"]})
    require(blocks(mir,r"<impl at [^>]+>::drop\(_1: &mut Fd\) -> \(\)"),{
        "bb0":["_3 = copy ((*_1).0: i32);","_2 = libc::close(move _3) -> [return: bb1, unwind unreachable];"],
        "bb1":["return;"]})
    return dict(convert=file_ops.conversions(mir,blocks),raw=file_ops.descriptors(mir,blocks,arch),
                data=method("data"),reopen=method("reopen_data"))


def extract(c):
    ins,rem = c["insertModule"],c["removeModule"]
    def const(block):
        return re.search(r"const (\d+)_u32",block[0])[1]
    def denied(block):
        return re.search(r"Err\((\d+)_i32\)",block[0])[1]
    nr, = re.findall(r"syscall\(const (\d+)_i64, move _24, move _25, move _20\)",ins[21][-1])
    (delete,flags), = re.findall(r"syscall\(const (\d+)_i64, move _15, const (\d+)_i32\)",rem[13][-1])
    (write,regular), = re.findall(r"data\(move _1, move _2, const (\w+), const (\w+)\)",ins[5][-1])
    # Marker arguments bind the exact descriptor, byte slice and raw status
    # locals in FileBindings.mir.in. Both flag arms rejoin before as_ptr.
    def bind(path,**args):
        for k,v in args.items():
            path = path.replace("."+k,"(."+v+")")
        return path
    insert=project(ins,{1:"wrong",3:"sealed",7:"openErr",13:"invalid",14:"compressed"},
                   {4:"deny",5:"openFd",9:"convert",10:"failedOpen",15:"badBytes",16:"close",
                    21:"finit",23:"save",24:"free",25:"close"})
    remove=project(rem,{1:"wrong",3:"sealed",7:"invalid"},
                   {4:"deny",5:"convert",10:"badBytes",13:"delete",15:"save",16:"free"})
    return dict(
        load=project(c["manageEach"],{31:"dry",35:"failed",36:("already",17,0),38:"single"},
                     {34:"invoke",42:"error",44:"ok"},31),
        unload=project(c["manage"],{239:"dry",244:"failed"},{241:"invoke"},239,
                       {246:"[.error]",248:"[.ok]"}),
        flags=project(ins,{14:"compressed"},{},14,{17:const(ins[17]),18:const(ins[18])}),
        insert=bind(insert,deny="result (some "+denied(ins[4])+")",openFd=f"openFd path {write} {regular}",
                    convert="convert args",failedOpen="result openCode",badBytes="result invalidCode",
                    close="close fd",finit=f"finit {nr} fd payload (flags compressed)",save="result status"),
        remove=bind(remove,deny="result (some "+denied(rem[4])+")",convert="convert name",
                    badBytes="result invalidCode",delete=f"delete {delete} payload {flags}",save="result status"))


def validate(arch,files,out):
    path, = [p for p in files if p.name.startswith("rustbox_sys-")]
    c,hits = group([path],arch,"FileBindings",2,__name__,{"insertModule","removeModule"}.__contains__)
    # Reuse the applet graphs at the effect boundary, counted by module_path.
    app, = [p for p in files if p.name.startswith("rustbox_archive-") and "fn archives::run(" in p.read_text()]
    caller,_ = group([app],arch,"ArchiveTools",2,__name__,{"manageEach","manage"}.__contains__)
    c.update(caller)
    caller_text = app.read_text()
    plain, = re.findall(r"^const manage::\{closure#2\}::promoted\[0\]: [^\n]+\{\n(.*?)^\}",
                        caller_text,re.M|re.S)
    require(instructions(plain),[["_1 = Plain;","_0 = &_1;","return;"]])
    mir = path.read_text()
    check_layouts(arch,out,("rustbox_sys",),{
        "primitives::files::Files":"named sys job sealed ancestors source_pins inputs outputs suffix proc link_errors exchange copy_links",
        "primitives::files::Job":"Copy Install Link Move Extract Compress Inspect Insert Unload"})
    constants = re.findall(r"^const files::<impl at [^>]+>::(insert_module|remove_module)::promoted\[0\]: [^\n]+\{\n(.*?)^\}",
                           mir,re.M|re.S)
    base = helpers(mir,arch)
    literal, = re.findall(r"^const manage::promoted\[3\]: [^\n]+\{\n(.*?)^\}",caller_text,re.M|re.S)
    row, = instructions(literal)
    require(row[1:],["_0 = &_1;","return;"])
    base["single"] = str(list(re.fullmatch(r'_1 = const b"([a-z]+)";',row[0])[1].encode()))
    for name,body in constants:
        row, = instructions(body)
        require(row[1:],["_0 = &_1;","return;"])
        base[name.split("_")[0]+"Job"] = re.fullmatch(r"_1 = Job::(Insert|Unload);",row[0])[1]
    require(sorted(n for n,_ in constants),["insert_module","remove_module"])
    base["arm"] = str(arch=="aarch64").lower()
    load = "insert .Insert true [97] [120] true (.ok 19) (some 8) = " \
           "[.openFd [97] false true,.convert [120],.finit finitNr 19 [120,0] 4,.result (some 8),.free,.close 19]"
    unload = "remove .Unload true [97] none = [.convert [97],.delete deleteNr [97,0] 2048,.result none,.free]"
    nr = 273 if arch=="aarch64" else 313
    verify(arch,out,"ModuleKernel",c,hits,lambda c:{**base,**extract(c)},"errnoBeforeCleanup",(
        ("insertModule",1,"otherwise: bb2","otherwise: bb3",
         "insert .Unload true [] [] false (.ok 3) none = [.result (some 1)]"),
        ("insertModule",3,"0: bb4","0: bb5",
         "insert .Insert false [] [] false (.ok 3) none = [.result (some 1)]"),
        ("insertModule",5,"const false","const true",load),
        ("insertModule",7,"1: bb10","1: bb9",
         "insert .Insert true [] [] false (.error 2) none = [.openFd [] false true,.result (some 2)]"),
        ("insertModule",13,"1: bb15","1: bb14",
         "insert .Insert true [] [0] false (.ok 4) none = [.openFd [] false true,.convert [0],.result (some 22),.close 4]"),
        ("insertModule",14,"otherwise: bb17","otherwise: bb18",load),
        ("insertModule",21,f"const {nr}_i64","const 0_i64",load),
        ("insertModule",22,"bb23","bb24",load),
        ("insertModule",23,"bb24","bb25",load),
        ("insertModule",24,"bb25","bb26",load),
        ("removeModule",1,"otherwise: bb2","otherwise: bb3","remove .Insert true [] none = [.result (some 1)]"),
        ("removeModule",3,"0: bb4","0: bb5","remove .Unload false [] none = [.result (some 1)]"),
        ("removeModule",7,"1: bb10","1: bb9","remove .Unload true [0] none = [.convert [0],.result (some 22)]"),
        ("removeModule",13,"2048_i32","0_i32",unload),
        ("removeModule",14,"bb15","bb16",unload),
        ("removeModule",15,"bb16","bb17",unload),
        ("manageEach",31,"otherwise: bb44","otherwise: bb32","onInsert true false none = [.ok]"),
        ("manageEach",38,"otherwise: bb39","otherwise: bb40",
         "onInsert false true (some 17) = [.invoke,.error]"),
        ("manage",239,"otherwise: bb248","otherwise: bb240","onRemove true none = [.ok]"),
        ("manage",244,"1: bb246","1: bb245","onRemove false (some 2) = [.invoke,.error]")))
    return hits
