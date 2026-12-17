"""Project archive writer admission, local records, counters and EOCD writes."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    p = c["pushZip"]
    def count(name):
        block = c[name][0][0]
        op, = re.findall(r"(\w+)\(copy \(\*_7\), move _3\)",block)
        require(project(c[name],{},{0:"forward"}),"(.forward :: [])")
        return {"Add":"+","Sub":"-"}[op]
    return dict(
        pooled=count("zipEncode"),other=count("zipCommit"),
        write=project(c["zipRead"],{0:"(next > 134217728)"},{2:"fail",3:"sink"}),
        admit=project(p,{1:"dir",3:"(!file)",11:"invalid",13:"dir",17:"empty",21:"empty",
            25:"slash",29:"fresh",30:"dir"},{6:"fail",9:"member",14:"fail",18:"skip",
            28:"insert",34:"fail",35:"slash"},0,{37:"[.limits]"}),
        limits=project(p,{38:"(count ≥ 65535)",41:"(path > 65535)",43:"(size ≥ 4294967295)",
            51:"(expanded + size > 4294967296)"},{46:"fail",53:"fail"},37,{52:"[.account]"}),
        flags=project(p,{52:"data",57:"data",62:"ascii",67:"utf",74:"plain"},
            {55:"plain",56:"choose",58:"descriptor",59:"zero",68:"utf",70:"zero",
             75:"store",76:"method8",77:"localHeader"},52,{80:"[.loop]"}),
        field=project(p,{81:"more"},{82:"little",84:"extend"},80,{85:"[.loop]",86:"[.body]"}),
        body=project(p,{94:"bad .header",100:"bad .name",105:"pool",108:"bad .pool",
            115:"bad .codec",123:"data",126:"bad .marker",132:"bad .info",164:1},
            {92:"header",98:"name",106:"pool",113:"codec",120:"crc",124:"marker",130:"info",
             96:"fail",102:"fail",110:"fail",117:"fail",128:"fail",134:"fail"},
            86,{137:"[.central]"}),
        central=project(p,{144:"dir",153:"(offset + length + 22 > 134217728)"},
            {137:"central",139:"common",140:"info",142:"lengths",143:"zero",145:"directory",
             146:"regular",148:"mode",150:"offset",151:"name",155:"fail",156:"ok"},137),
        finish=project(c["finishZip"],{1:"nonempty",7:"bad .central",13:"bad .endRecord",
            19:"bad .diskCount",25:"bad .count",32:"bad .length",38:"bad .offset"},
            {3:"fail",5:"central",9:"endRecord",17:"diskCount",23:"count",30:"length",
             36:"offset",39:"comment",10:"fail",15:"fail",21:"fail",27:"fail",34:"fail",40:"fail"},
            stops={42:"(if bad .comment then [.fail] else [.ok])"}))


def validate(arch,files,out):
    names = {"pushZip","zipRead","zipEncode","zipCommit","finishZip"}
    c,hits = group(files,arch,"ArchiveTools",5,__name__,names.__contains__)
    text = files[0].read_text()
    # Check operands referenced outside the five function bodies.
    base = r"zip::<impl at applets/archive/src/archives/zip.rs:[^\n]+?>::"
    vals = re.findall(r"const "+base+r"(push|finish)::promoted\[(\d+)\]:[^\n]+?\{\s+let[^{}]+bb0: \{\s+_1 = (.+);\s+_0 = &_1;\s+return;",text)
    kind = "rustbox_primitive_core::archive::Kind::"
    require(sorted(vals),[("finish","0","[const 0_u8; 2]")]+[("push",str(i),v)
        for i,v in enumerate(("Deflate","Plain","const 92_u8",kind+"File",kind+"Directory"))])
    require(re.findall("fn "+base+r"push::\{closure#0\}[^\n]+\{(?:[^\n]*\n){2,12}    bb0: \{[^{}]+_3 = copy \(\*_2\);\s+_0 = Le\(copy _3, const (\d+)_u64\);",text),["4294967296"])
    # Group a straight-line block so the arithmetic operation itself can be mutated.
    for name in ("zipEncode","zipCommit"):
        c[name][0] = [" ".join(c[name][0])]
    verify(arch,out,"ZipWriter",c,hits,extract,"zipRead",(
        ("zipRead",0,"otherwise: bb1","otherwise: bb3","write 134217728 1 false = (134217729,[.fail])"),
        ("zipEncode",0,"Add(","Sub(","pooled 5 3 = 8"),
        ("zipCommit",0,"Add(","Sub(","other 5 3 = 8"),
        ("pushZip",29,"bb31","bb30","admit false true false false false false = [.member,.insert,.fail]"),
        ("pushZip",51,"bb53","bb52","limits 1 1 1 4294967296 = [.fail]"),
        ("pushZip",108,"bb110","bb109","body true false (· == .pool) = [.header,.name,.pool,.fail]"),
        ("pushZip",132,"bb134","bb133","body true true (· == .info) = [.header,.name,.pool,.crc,.marker,.info,.fail]"),
        ("pushZip",153,"bb154","bb156","(central false 134217706 1).getLast? = some .fail"),
        ("finishZip",1,"bb2","bb4","finish false (fun _ => false) = [.fail]"),
        ("finishZip",38,"bb40","bb39","(finish true (· == .offset)).getLast? = some .fail")))
    return hits
