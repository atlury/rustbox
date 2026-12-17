"""Follow ZIP option bytes, operands and terminal command selection in release MIR."""
import re
from launch_path import group, project, verify
from compose import require


def extract(c):
    z = c["zipRun"]
    # Each command-length switch is followed by literal byte tests.
    def flags(name):
        match = {}
        for pc in (63,67,71,79,85,91,97,103,109):
            match[pc] = len(name)
            size, = re.findall(r"\[(\d+): bb",z[pc][-1])
            if int(size)==len(name):
                match.update(enumerate(name.encode(),pc+1))
        def path(tag):
            return project(z,{**match,60:tag,124:"z1",127:"z1"},{},60,{
                62:".reject",131:".ignore",123:".recursive",122:".store",121:".names",
                128:".names",118:".listing",117:".test",116:".pipe",115:".overwrite"})
        tags = sorted(map(int,re.findall(r"(\d+): bb",z[60][-1])))
        return f"  | .{name} => "+"".join(f"if b = {n} then {path(n)} else " for n in tags)+path(256)
    require(z[34][0],"_13 = const false;")
    return dict(
        flags="\n".join(map(flags,("zip","unzip","zipinfo"))),
        operand=project(z,{31:"opts",33:"stop",36:"opts",38:"dest",40:"unzip",44:"missing",
                      51:"opts",52:"long",54:("dash",45,0),134:"first"},{},31,
                     {34:".stop",46:".directory",47:".reject",55:".flags",135:".archive",136:".member"}),
        run=project(z,{143:"missing",144:"create",149:"empty",153:"named",158:"dot",167:"info",
                    168:("listing",116,0),173:("extract",120,0),174:"pipe"},{},141,
                    {145:".reject",150:".reject",162:".suffix",165:".create",169:".reject",
                     176:".reject",178:".unpack"}))


def validate(arch,files,out):
    c,hits = group(files,arch,"ArchiveTools",1,__name__,{"zipRun"}.__contains__)
    verify(arch,out,"ZipCommand",c,hits,extract,"zipRun",(
        ("zipRun",33,"bb34","bb35","token true true false false false true true true = .stop"),
        ("zipRun",44,"bb47","bb46","token true false true true true true true true = .reject"),
        ("zipRun",134,"bb136","bb135","token false false false false false false false false = .member"),
        ("zipRun",60,"111: bb109","111: bb103","flag .unzip 111 false = .overwrite"),
        ("zipRun",127,"bb129","bb128","flag .unzip 49 false = .reject"),
        ("zipRun",149,"bb150","bb152","drive false true true false false false false false false = .reject"),
        ("zipRun",158,"bb160","bb159","drive false true false true false false false false false = .suffix"),
        ("zipRun",174,"bb176","bb178","drive false false false false false false true false true = .reject")))
    return hits
