"""Follow the numbered backup carry and publication flag into renameat2."""
import re
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify
from values import bodies, instructions


def extract(c):
    p,m = c["backupPath"],c["maxVersion"]
    def byte(pc,i):
        n, = re.findall(r"const (\d+)_u8",p[pc][i])
        return n
    def flag(name,pc,var):
        arg = c[name][pc][-1].split(") ->")[0].split(", ")[-1]
        return {f"move {var}":"numbered","const false":"false"}[arg]
    require("::rev(" in p[19][-1] and "Lt(" in p[25][2] and "Add(" in p[26][0],True)
    require("::gt(" in m[30][-1] and "is_ascii_digit" in m[26][-1],True)
    require("From<bool>>::from(move _4)" in c["wrapper"][0][-1],True)
    require("move _5)" in c["wrapper"][1][-1],True)
    tag, = re.findall(r"const (\d+)_isize",c["justCreated"][5][1])
    # Project the non-directory EXDEV branch. The fallback result is
    # overwritten only on rename failure, before deciding on source removal.
    mv = c["move"]
    require(mv[364][0], "_435 = const false;")
    require("::unlink(move _502, copy _414)" in mv[395][-1],True)
    require("::unlink(move _463, move _432)" in mv[368][-1],True)
    # In copy_one, _525 holds the result of finish_attrs until an error
    # clears it. Preserve its value across joins instead of assuming success.
    cp = c["copyOne"]
    require("_525 = CpOpts::finish_attrs(" in cp[476][-1],True)
    writes = {476:"attrs"}
    for pc in (477,494,511,518,534):
        writes[pc] = {"_525 = const false;":0,"_525 = const true;":1}[cp[pc][0]]
    for pc in (478,500,512,524,537):
        require("_525" in cp[pc][0],True)
    require((cp[543][0],cp[551][0]),("_0 = const false;","_0 = const true;"))
    require("::unlink(move _592, move _12)" in cp[539][-1],True)
    require("::rename_noreplace(move _578, move _579, copy _2," in cp[530][-1],True)
    return {
        "copy":project(cp,{475:"failed",478:None,479:1,480:0,491:"modeErr",500:None,501:1,
            502:"present",504:"statErr",507:"same",512:None,514:"backup",517:"backupErr",
            524:None,531:"renameErr",537:None,538:"owned"},
            {503:"inspect",516:"reserve",530:"publish",539:"clean"},474,
            {543:"[.reject]",551:"[.record]"},writes=writes),
        "cleanup":project(c["stageBytes"],{5:"failed",6:"owned"},{7:"clean"},5),
        "install":project(c["install"],
            {373:"failed",375:"strip",378:"stripErr",386:"times",389:"timeErr",
             399:"attrErr",406:"backup",410:"backupErr",420:"renameErr",421:"saved"},
            {380:"clean",394:"clean",401:"clean",409:"reserve",414:"clean",
             419:"publish",424:"restore",427:"clean",433:"record"},
            371,{460:"[]",462:"[]",463:"[]",434:"[]"}),
        "move":project(mv,{354:"ready",355:0,361:"renameErr",366:"ready",
            367:"owned",370:"saved",375:0,388:"statErr",391:"same",392:0},
            {360:"publish",368:"clean",372:"restore",387:"inspect",395:"remove"},
            353,{416:"[]",397:"[]",398:"[]"}),
        "tag":tag,
        "duplicate":project(c["justCreated"],{0:("directory",16384,0),3:"seen",5:"forced"},{8:"reject"}),
        "limit":byte(25,2), "step":byte(26,0), "zero":byte(27,0), "one":byte(30,-1),
        "digit":project(p,{25:"small"},{26:"increment",27:"reset"},25,{22:"[]",43:"[]"}),
        "carry":project(p,{29:"carry"},{30:"prepend"},29,{32:"[]"}),
        "replace":project(m,{15:"base",17:"marker",19:"suffix",21:"nonempty",23:"positive",
                             24:"bounded",27:"digits",31:"larger"},{33:"save"},14,{42:"[]"}),
        "copyFlag":flag("backup",4,"_9"), "linkFlag":flag("linkOne",103,"_111"),
        "sysFlag":flag("syscall",15,"_4"),
        "failure":project(c["backup"],{1:1,5:"failed"},{8:"reject",9:"save"}),
        "same":project(c["cp"],{229:"numbered"},{230:"reject"},229,{231:"[]"}),
    }


def validate(arch,files,out):
    check_layouts(arch,out,("rustbox_primitives",),{
        "ports::copy_common::BackupType":"None Simple Existing Numbered",
    })
    paths = [p for p in files if p.name.startswith("rustbox_primitives-")
             and "fn find_backup_path(" in p.read_text()]
    names = {"backupPath","backup","maxVersion","cp","justCreated","stageBytes","install","copyOne"}
    c,hits = group(paths,arch,"FileOps",8,__name__,names.__contains__)
    code,links = group(paths,arch,"Listings",1,__name__,lambda n:n=="linkOne")
    c.update(code)
    hits.update(links)
    code,moves = group(paths,arch,"Utilities",1,__name__,lambda n:n=="move")
    c.update(code)
    hits.update(moves)
    for p in files:
        if p.name.startswith("rustbox_sys-"):
            for _,sig,b in bodies(p.read_text()):
                for fn,key in (("rename_noreplace","wrapper"),("rename_flags","syscall")):
                    if f"::{fn}(" in sig:
                        require(key in c,False)
                        c[key] = instructions(b)
    nr = 276 if arch=="aarch64" else 316
    require(f"syscall(const {nr}_i64," in c["syscall"][15][-1],True)
    verify(arch,out,"Backup",c,hits,extract,"backupPath",(
        ("justCreated",(5,1),"3_isize","2_isize","duplicate false true 2 = [.reject]"),
        ("backupPath",(26,0),"1_u8","2_u8","advance [49] = [50]"),
        ("backupPath",(27,0),"48_u8","49_u8","advance [57] = [48,49]"),
        ("backupPath",29,"bb30","bb32","advance [] = [49]"),
        ("backupPath",25,"bb26","bb27","advance [48] = [49]"),
        ("maxVersion",31,"bb35","bb32","choose true true true true true true true false = []"),
        ("backup",4,"move _9","const false","protect false true = true"),
        ("linkOne",103,"move _111","const false","protect true true = true"),
        ("syscall",15,"move _4","const false","protect false true = true"),
        ("backup",5,"bb6","bb9","finish true = [.reject]"),
        ("copyOne",(477,0),"false","true","copyOps true true false false false true false false false true = [.clean,.reject]"),
        ("copyOne",(511,0),"false","true","copyOps false true false true false false false false false true = [.inspect,.clean,.reject]"),
        ("copyOne",531,"bb532","bb535","copyOps false true false false false true false false true true = [.publish,.clean,.reject]"),
        ("stageBytes",6,"bb10","bb7","cleanOnError true false = []"),
        ("install",399,"bb400","bb406","installOps false false false false false true false false false false = [.clean]"),
        ("install",420,"bb421","bb432","installOps false false false false false false true false true true = [.reserve,.publish,.restore,.clean]"),
        ("move",364,"bb367","bb375","moveOps true true true false false true = [.publish,.clean]"),
        ("move",391,"bb393","bb392","moveOps true false true false false false = [.publish,.inspect]"),
        ("cp",229,"bb230","bb231","sameFile true = [.reject]"),
    ))
