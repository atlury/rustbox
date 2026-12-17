"""Project encoding and decoding decisions from the release compression driver."""
import re
from graph_group import check_layouts
from launch_path import group, project, verify

FORMATS = "plain raw gzip xz bzip zstd lz4 legacy".split()
STATUS = "input output endStream".split()
NAMES = {"encode","zstdPush","pump","decodeWith","replay","decodeStep"}


def extract(c):
    def cases(tags,fn):
        return "\n".join(f"  | .{tag} => {fn(i)}" for i,tag in enumerate(tags))
    def encode(i):
        return project(c["encode"],{1:int(i==5),6:"dict",14:"failed",20:"feedErr",25:i,
                       44:"bcj",57:int(i==2),60:"feedErr",66:"feedErr"},
                       {8:"zstd",10:"zdict",15:"checksum",16:"fail",18:"feed",21:"finish",
                        22:"fail",31:"raw",33:"plain",35:"legacy",39:"gzip",42:"xz",
                        43:"size",45:"filter",49:"bzip",53:"lz4",58:"chunks",62:"fail",
                        64:"feed",68:"fail",70:"finish"})
    def decode(i):
        return project(c["decodeWith"],{64:int(i!=0),65:"bytes",70:int(i==5),72:i,
                       95:int(i==5),97:"dict",108:"failed"},
                       {67:"fail",73:"lz4",75:"bzip",76:"xz",77:"gzip",78:"raw",
                        79:"legacy",80:"plain",98:"zstd",100:"zdict",106:"visit",
                        109:"drain",110:"fail"},63)
    z,p,d = c["zstdPush"],c["pump"],c["decodeStep"]
    def header(tests,labels,entry,stops):
        return project(c["decodeWith"],tests,labels,entry,stops)
    limit, = re.findall(r"const (\d+)_i32",c["encode"][4][-1])
    size, = re.findall(r"const (\d+)_usize",c["encode"][58][-1])
    h = c["decodeWith"]
    def constant(pc,ty="u8"):
        value, = re.findall(r"const (\d+)_"+ty," ".join(h[pc]))
        return value
    def tag(pc):
        value, = re.findall(r"\[(\d+): bb",h[pc][-1])
        return int(value)
    def op(block):
        name, = re.findall(r"as Ord>::(min|max)\(",block[-1])
        return name
    return dict(
        four=constant(19,"usize"),lo=constant(21),hi=constant(25),last=constant(24),
        second=str(tag(22)),third=str(tag(23)),eight=str(tag(27)),
        buf=constant(34,"usize"),clip=op(h[38]),take=op(c["replay"][4]),
        limit=limit,size=size,encode=cases(FORMATS,encode),decode=cases(FORMATS,decode),
        # Output is delivered before advancing the input slice.
        push=project(z,{1:"finish",7:"bad",9:"written",15:"io"},
                     {2:"finish",3:"feed",4:"call",10:"fail",13:"write",17:"fail",19:"advance"},0,{20:"[]"}),
        pump=project(p,{1:"finish",8:"bad",10:"written",16:"io"},
                     {2:"finish call",4:"feed call",11:"fail",14:"write",18:"fail",20:"advance"},0,{21:"[]"}),
        zNext=cases(STATUS,lambda i:project(z,{20:i,22:"finish",23:"finish",24:"progress",28:"empty",32:"empty"},
                    {},20,{1:".again",29:".done",33:".done",35:".fail"})),
        pNext=cases(STATUS,lambda i:project(p,{21:i,23:"progress",24:"finish",25:"finish",28:"empty"},
                    {},21,{1:".again",26:".done",29:".done",33:".fail"})),
        fill=header({3:"room",7:"bad",9:"got"},{5:"read"},3,
                    {10:"[.fail]",15:"[.detect]",13:"[.advance,.again]"}),
        probe=header({16:"explicit",19:"four",21:"lo",25:"hi",22:("second",tag(22),0),
                      23:("third",tag(23),0),24:"last",27:("eight",tag(27),0)}, {},15,
                     {26:".detect",28:".fail",30:".size"}),
        skip=header({36:"pending",42:"bad"},{38:"size",40:"read"},36,
                    {2:"[.again]",43:"[.advance]",44:"[.fail]"}),
        after=cases(FORMATS,lambda i:header({49:("skipped",0,1),51:"bytes",52:i},{},49,
                                           {55:"false",56:"true"})),
        select=header({57:"explicit",58:("legacy",7,0),59:("lz4",6,0)}, {},57,
                      {60:".detect",61:".given",62:".legacy"}),
        replay=project(c["replay"],{1:"empty"},{2:"read",4:"size",7:"write",9:"advance"}),
        request=cases(STATUS,lambda i:project(d,{2:int(i==2),3:"pending",5:"eof",9:"bad",
                      11:"got",20:int(i==0),21:"pending",23:"eof",29:"bad"},
                      {7:"read",27:"read"},1,{12:"[.fail]",16:"[.fail]",18:"[.done]",
                      25:"[.fail]",30:"[.refill,.call]",31:"[.fail]",34:"[.call]"})),
        call=project(d,{34:"z",35:"eof",39:"bad",47:"bad",68:"eof",75:"bad"},
                     {36:"finish",44:"feed",69:"finish",71:"feed"},34,
                     {40:"[.done]",41:"[.fail]",48:"[.advance]",49:"[.fail]",76:"[.advance]",77:"[.fail]"}),
        zStatus=project(d,{51:"needsOutput",53:"left"},{},51,{55:".output",56:".input"}),
        zReturn=project(d,{57:"written",60:"full",61:"used"},{},57,{58:".write",63:".fail",1:".again"}),
        pReturn=project(d,{76:"written",81:"full",82:"used"},{},76,{79:".write",84:".fail",1:".again"}))


def validate(arch,files,out):
    code,hits = group(files,None,"CompressionTools",len(NAMES),__name__,NAMES.__contains__)
    check_layouts(arch,out,("compcol","zrip_core","zrip_encode"),{
        "traits::Progress":"named consumed written","traits::Status":"InputEmpty OutputFull StreamEnd",
        "push::Progress":"named consumed produced status","push::Status":"NeedsInput NeedsOutput Finished",
        "push::EndOp":"Continue Flush End"})
    verify(arch,out,"StreamPath",code,hits,extract,"encode",(
        ("encode",57,"bb64","bb58","enc .raw false false false false = [.raw,.feed,.finish]"),
        ("encode",20,"bb22","bb21","enc .zstd false false true false = [.zstd,.checksum,.feed,.fail]"),
        ("zstdPush",24,"bb26","bb25","pushNext .output true true false = .fail"),
        ("pump",16,"bb18","bb17","send false false false true true = [.feed,.call,.write,.fail]"),
        ("decodeWith",108,"bb109","bb110","dec .gzip true false false = [.gzip,.visit,.drain]"),
        ("decodeWith",22,"42: bb23","41: bb23","classify 8 80 42 77 24 = .size"),
        ("decodeWith",38,"::min(","::max(","window 3 = 3"),
        ("replay",4,"::min(","::max(","serveSize 8 3 = 3"),
        ("decodeWith",27,"bb28","bb30","probe false true true true true true true false = .fail"),
        ("decodeWith",42,"bb44","bb43","skip true true = [.size,.read,.fail]"),
        ("replay",1,"bb4","bb2","replayed false = [.size,.write,.advance]"),
        ("decodeStep",3,"bb4","bb5","request .endStream true true false false = [.fail]"),
        ("decodeStep",39,"bb41","bb40","invoke true true true = [.finish,.fail]"),
        ("decodeStep",53,"bb54","bb56","zStatus false true = .output"),
        ("decodeStep",82,"bb83","bb86","resume false false true false = .fail")))
    return hits
