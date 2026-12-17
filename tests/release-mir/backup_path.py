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
    return {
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
        "same":project(c["cp"],{224:"numbered"},{225:"reject"},224,{226:"[]"}),
    }


def validate(arch,files,out):
    check_layouts(arch,out,("rustbox_primitives",),{
        "ports::copy_common::BackupType":"None Simple Existing Numbered",
    })
    paths = [p for p in files if p.name.startswith("rustbox_primitives-")
             and "fn find_backup_path(" in p.read_text()]
    names = {"backupPath","backup","maxVersion","cp","justCreated"}
    c,hits = group(paths,arch,"FileOps",5,__name__,names.__contains__)
    code,links = group(paths,arch,"Listings",1,__name__,lambda n:n=="linkOne")
    c.update(code)
    hits.update(links)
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
        ("cp",224,"bb225","bb226","sameFile true = [.reject]"),
    ))
