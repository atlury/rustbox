"""Join ZIP stream acceptance, shared output policy and archive temporary creation."""
import re
from compose import require
from launch_path import group, project, verify


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",2,__name__,{"stage","output"}.__contains__)
    # compose.archive follows finish, metadata and rename through the closures.
    staged, = re.findall(r"^def staged : List Flags := (.*)$",(out/(arch+"-compose.lean")).read_text(),re.M)
    def module(name):
        text = (out/(arch+"-zip"+name+".lean")).read_text()
        return text.split("#print axioms")[0].split("namespace Checked")[1]
    delivery,writer = module("delivery"),module("extract")
    require(c["stage"][56],["goto -> bb26;"])

    def extract(c):
        s = c["stage"]
        first,last = re.findall(r"const (\d+)_i32",s[12][-1])
        def policy(kind):
            return project(s,{1:"empty",3:"slash",6:"dot",11:"error",13:("absent",2,0),
                              14:"replace",15:kind},{},0,{8:"false",12:"true",18:"false",20:"false"})
        return dict(first=first,last=last,delivery=delivery,writer=writer,staged=staged,
            regular=policy(0o100000),link=policy(0o120000),other=policy(0o040000),
            step=project(s,{27:"more",39:"bad",40:("busy",17,0),48:"failed"},
                         {30:"reject",38:"create",41:"reject",45:"finish",46:"commitIfOk",50:"unlink",53:"result"},
                         26,{56:"[.retry]"}),
            output=project(c["output"],{1:"pipe"},{2:"stdout",4:"publish"}))
    verify(arch,out,"ArchiveStage",c,hits,extract,"stage",(
        ("stage",1,"bb8","bb10","admit .file true false false true true true = false"),
        ("stage",6,"bb7","bb10","admit .link false false true true true true = false"),
        ("stage",14,"bb18","bb15","admit .file false false false false false false = false"),
        ("stage",15,"40960: bb17","40960: bb16","admit .link false false false false false true = true"),
        ("stage",13,"2: bb21","2: bb20","admit .other false false false true true false = true"),
        ("stage",27,"bb30","bb29","step false false false false = [.reject]"),
        ("stage",40,"bb55","bb41","step true true true false = [.create,.retry]"),
        ("stage",48,"bb49","bb52","step true false false true = [.create,.finish,.commitIfOk,.unlink,.result]"),
        ("output",1,"bb4","bb2","route false = [.publish]")))
    return hits


def crc(arch,out):
    from values import here, check_lean
    def source(label):
        return (out/(arch+"-"+label+".lean")).read_text().split("#print axioms")[0]
    numeric = source("numeric").replace("namespace Checked","namespace Numeric")
    stage = source("archivestage").removeprefix("import Std\n")
    extra = (here/"ZipCrc.lean.in").read_text()
    names = re.findall(r"^theorem (\w+)",extra,re.M)
    p = out/(arch+"-zipcrc.lean")
    p.write_text(numeric+"end Numeric\n"+stage+extra+
                 "".join("#print axioms "+n+"\n" for n in names)+"end Checked\n")
    check_lean(p,names)
    print(arch,len(names),"ZIP checksum composition theorems")
