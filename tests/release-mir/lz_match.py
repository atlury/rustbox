"""Project the Vec and slice LZ4 block decoders and their match strategies."""
import re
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
    return dict(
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
    return hits
