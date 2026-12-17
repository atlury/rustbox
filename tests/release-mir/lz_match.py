"""Project the Vec and slice LZ4 block decoders and their match strategies."""
import re
import subprocess
from values import here
from compose import require
from launch_path import group, project, verify

KEYS = {"blockAppend","blockInto","lzCopy","copyWithin"}


def extract(c):
    v,s = c["lzCopy"],c["copyWithin"]
    # The logical cursor can advance less than the 16 bytes stored. Bind
    # both wide-loop increments and the short periodic-copy stride.
    require(v[10][0],"_4 = Add(copy _4, const 16_usize);")
    require(s[6][0],"_12 = Add(copy _12, const 16_usize);")
    require(s[35][0],"_62 = Add(copy _62, copy _59);")
    require(v[37][0],"_58 = Add(move _59, copy _52);")
    def width(block, index, code=s):
        n, = re.findall(r"Add\(.*?, const (\d+)_usize\)", code[block][index])
        return n
    def stride(code,pc):
        a,b = re.findall(r"const (\d+)_usize"," ".join(code[pc][:2]))
        return f"{b} - {a} % d"
    def minimum(code,pc):
        op, = re.findall(r"as Ord>::(min|max)\(",code[pc][-1])
        return op
    def ext(b,read,add,byte,again):
        require(b[again],[f"goto -> bb{read-1};"])
        return project(b,{read:"present",add:"overflow",byte:("more",255,0)},{},read,
                       {read+2:".eof",byte+1:".reject",
                        again:".skip",again-1:".done"})
    def decoder(name,lit,match,last):
        b = c[name]
        def choose(pcs,tests,start,ends):
            return project(b,dict(zip(pcs,tests)),{},start,ends)
        tests = ["positive","short","full","small","src16","dst16"]
        p,q,r = lit
        literals = choose(p,tests,p[0],dict(zip(q,[".skip",".eof",".reject",".fast",".exact"])))
        p,q = match
        distance = choose(p,["done","short",("zero",0,1),"far"],p[0],
                          dict(zip(q,[".done",".eof",".reject",".reject",".length"])))
        check,fail,copy = last
        fits = choose([check],["full"],check,{fail:"false",copy:"true"})
        extra, = re.findall(r"Add\(const (\d+)_usize,",b[r][0])
        return {name+"Lit":literals,name+"Dist":distance,name+"Fits":fits,name+"Base":extra}
    def fields(name,token,dist,match,copy,restart):
        b = c[name]
        def constant(pc,index,op):
            n, = re.findall(rf"{op}\(.*?, const (\d+)_",b[pc][index])
            return n
        require("is_empty(copy _1)" in b[0][-1] and "::Ok(" in b[2][0],True)
        require("UnexpectedEnd" in b[token+1][0],True)
        require(project(b,{token-1:"present"},{},restart,{token:"true",token+1:"false"}),
                "(if present then true else false)")
        require(b[copy+1][-1],f"goto -> bb{restart};")
        require("copy_match" in b[copy][-1] and f"bb{copy+1}," in b[copy][-1],True)
        require("BitOr(" in b[dist][3],True)
        require((constant(token,2,"Add"),constant(dist,4,"Add")),("1","2"))
        def threshold(pc,entry,skip):
            tag, = re.findall(r"\[(\d+): bb",b[pc][-1])
            return project(b,{pc:(f"(n = {tag})",int(tag),0)},{},pc,{entry:"true",skip:"false"})
        return {name+"Early":project(b,{1:"empty"},{},0,{2:"true",3:"false"}),
                name+"High":constant(token,3,"Shr"),name+"Low":constant(match,0,"BitAnd"),
                name+"Shift":constant(dist,2,"Shl"),name+"Pair":constant(dist-4,2,"Lt"),
                name+"Literal":threshold(token,token+2,token+16),
                name+"Match":threshold(match,match+1,match+2)}
    return dict(
        **fields("blockAppend",12,56,61,79,10),**fields("blockInto",7,51,55,72,5),
        vl=ext(c["blockAppend"],16,21,23,27),vm=ext(c["blockAppend"],65,70,71,75),
        sl=ext(c["blockInto"],11,16,18,22),sm=ext(c["blockInto"],59,64,65,69),
        vec=project(v,{2:"wide",3:"small",13:"separate",16:("one",1,0),20:"narrow"},{},2,
                    {4:".lane",14:".direct",17:".fill",21:".tile",42:".grow"}),
        buf=project(s,{0:"wide",1:"small",2:"space",9:"separate",12:("one",1,0),
                    17:"narrow",18:"space"},{},0,
                    {3:".lane",10:".direct",13:".fill",19:".tile",38:".grow"}),
        litStore=width(33,2,c["blockInto"]),litRead=width(34,2,c["blockInto"]),
        laneStore=width(5,4),tileStore=width(33,4),laneSpace=width(2,2),tileSpace=width(18,2),
        vecStep=stride(v,33),bufStep=stride(s,31),vecMin=minimum(v,45),bufMin=minimum(s,40),
        **decoder("blockAppend",([29,30,33,35,36],[49,31,34,38,45],76),
                  ([50,52,56,58],[51,53,60,59,61]),(77,78,79)),
        **decoder("blockInto",([24,25,27,29,30,32],[44,26,28,33,39],70),
                  ([45,47,51,52],[46,48,54,53,55]),(70,71,72)))


def validate(arch,files,out):
    c,hits = group(files,None,"Compcol",4,__name__,KEYS.__contains__)
    verify(arch,out,"LzMatch",c,hits,extract,"lzCopy",(
        ("blockAppend",1,"bb2","bb3","early true true = true"),
        ("blockInto",1,"bb3","bb2","early false false = false"),
        ("blockAppend",(12,3),"4_i32","3_i32","high true 32 = 2"),
        ("blockInto",(7,3),"4_i32","5_i32","high false 32 = 2"),
        ("blockAppend",(61,0),"15_u8","7_u8","low true 31 = 15"),
        ("blockInto",(55,0),"15_u8","7_u8","low false 31 = 15"),
        ("blockAppend",(56,2),"8_i32","7_i32","offset true 1 2 = 513"),
        ("blockInto",(51,2),"8_i32","9_i32","offset false 1 2 = 513"),
        ("blockAppend",(52,2),"2_usize","1_usize","shortPair true 1 = true"),
        ("blockInto",(47,2),"2_usize","3_usize","shortPair false 2 = false"),
        ("blockAppend",12,"15:","14:","needs true true 15 = true"),
        ("blockInto",7,"15:","14:","needs false true 15 = true"),
        ("blockAppend",61,"15:","14:","needs true false 15 = true"),
        ("blockInto",55,"15:","14:","needs false false 15 = true"),
        ("lzCopy",2,"bb13","bb3","mode true 5 24 false = .tile"),
        ("lzCopy",16,"bb17","bb20","mode true 1 20 false = .fill"),
        ("lzCopy",45,"::min(","::max(","advance true .grow 16 0 128 = 16"),
        ("copyWithin",2,"bb8","bb3","mode false 18 20 false = .grow"),
        ("copyWithin",18,"bb37","bb19","mode false 3 8 false = .grow"),
        ("copyWithin",(5,4),"16_usize","17_usize","width false .lane 16 0 1 = 16"),
        ("copyWithin",(33,4),"16_usize","15_usize","width false .tile 2 0 1 = 16"),
        ("copyWithin",(2,2),"16_usize","14_usize","padded .lane 4 18 = false"),
        ("copyWithin",(18,2),"16_usize","14_usize","padded .tile 4 18 = false"),
        ("blockInto",(33,2),"16_usize","17_usize","literalWidth false .fast 2 = (16,16)"),
        ("blockInto",(34,2),"16_usize","15_usize","literalWidth false .fast 2 = (16,16)"),
        ("copyWithin",40,"::min(","::max(","advance false .grow 5 0 31 = 5"),
        ("blockAppend",23,"bb27","bb26","extension true true true false true = .skip"),
        ("blockAppend",70,"bb72","bb71","extension true false true true false = .reject"),
        ("blockInto",11,"bb13","bb12","extension false true false false true = .eof"),
        ("blockInto",65,"bb69","bb68","extension false false true false true = .skip"),
        ("blockAppend",30,"bb31","bb32","lit true true true false true true true = .eof"),
        ("blockAppend",56,"bb60","bb57","dist true false false true false = .reject"),
        ("blockAppend",77,"bb78","bb79","fits true true = false"),
        ("blockInto",27,"bb28","bb29","lit false true false true true true true = .reject"),
        ("blockInto",32,"bb37","bb33","lit false true false false true true false = .exact"),
        ("blockInto",52,"bb53","bb55","dist false false false false true = .reject"),
        ("blockInto",70,"bb71","bb72","fits false true = false")))
    source = (out/(arch+"-lzmatch.lean")).read_text().split("#print axioms",1)[0]
    driver = out/(arch+"-lzvectors.lean")
    driver.write_text(source+(here/"LzVectors.lean.in").read_text())
    with driver.with_suffix(".cases").open("w") as cases:
        subprocess.run(["lean","--run",driver],stdout=cases,check=True,timeout=120)
    return hits
