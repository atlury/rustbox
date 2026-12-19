"""Check when sort can take a byte prefix shortcut and how ties fall back."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    def pick(name,start,tests,ends):
        return project(c[name],tests,{},start,ends)
    def flags(i):
        return {i:'fold',i+1:'dictionary',i+2:'printable'}
    size, = re.findall(r'\[(\d+): bb',c['prefixKey'][15][-1])
    return dict(
        fast=pick('fast',1,{1:'whole',2:'numeric'},{3:'!version',5:'false'}),
        cached=pick('cached',0,{0:'enabled',1:'different'},{2:'true',4:'false'}),
        trim=pick('prefixKey',0,{0:'blanks'},{1:'true',2:'false'}),
        base=pick('compareRows',2,{2:'blanks'},{3:'true',6:'false'}),
        prefix=pick('prefixKey',3,flags(3),{6:'true',19:'false'}),
        full=pick('keyCompare',4,flags(4),{7:'true',15:'false'}),
        keep=pick('transform',0,{0:'dictionary',2:'alnum',5:'blank',8:'printable',10:'visible'},
                  {6:'false',12:'false',14:'true'}),
        upper=pick('transform',14,{14:'fold'},{15:'true',17:'false'}),
        store=pick('prefixKey',12,{12:'kept'},{13:'true',14:'false'}),
        size=size,
        inverted=pick('prefixKey',25,{25:'reverse'},{26:'true',27:'false'}),
        rev=pick('keyCompare',18,{18:'reverse'},{19:'true',21:'false'}),
        tie=pick('compareRows',25,{25:'equal',26:'stable',27:'unique',28:'reverse'},
                 {29:'.backward',30:'.forward',32:'.unchanged',33:'.unchanged'}))


def validate(arch,files,out):
    c,_ = group(files,None,'SortPrefix',2,__name__)
    names = {'prefixKey','keyCompare','compareRows','transform'}
    body,_ = group(files,None,'OrderTools',len(names),__name__,names.__contains__)
    c.update(body)
    for name,pc,s in [('fast',3,'Not(move _5)'),('cached',1,'Ne(copy _3, copy _5)'),
                      ('prefixKey',3,'[const 0_u8; 8]'),('prefixKey',11,'KeyOpts::transform('),
                      ('prefixKey',15,'Add(copy _9, const 1_usize)'),('prefixKey',19,'const 8_usize'),
                      ('prefixKey',24,'from_be_bytes'),('prefixKey',26,'Not('),
                      ('keyCompare',9,'filter_map'),('keyCompare',12,'filter_map'),
                      ('compareRows',29,'cmp(move _3, move _2)'),('compareRows',30,'cmp(move _2, move _3)')]:
        require((name,pc,s in ' '.join(c[name][pc])),(name,pc,True))
    verify(arch,out,'SortPrefix',c,{},extract,'eligibility',[
        ('fast',1,'bb4','bb2','fast false false false = false'),
        ('fast',2,'bb5','bb3','fast true true false = false'),
        ('cached',0,'bb4','bb1','cached false true = false'),
        ('cached',1,'bb4','bb2','cached true false = false'),
        ('prefixKey',0,'bb1','bb2','trim true = true'),
        ('compareRows',2,'bb3','bb6','base true = true'),
        ('prefixKey',3,'bb6','bb4','transformPrefix true false false = true'),
        ('prefixKey',4,'bb6','bb5','transformPrefix false true false = true'),
        ('prefixKey',5,'bb6','bb19','transformPrefix false false true = true'),
        ('keyCompare',6,'bb7','bb15','full false false true = true'),
        ('transform',2,'bb3','bb4','keep true true false false false = true'),
        ('transform',5,'bb7','bb6','keep true false true true false = true'),
        ('transform',10,'bb12','bb11','keep false false false true false = false'),
        ('transform',14,'bb15','bb17','upper true = true'),
        ('prefixKey',12,'bb14','bb13','store false = false'),
        ('prefixKey',15,'8:','7:','width = 8'),
        ('prefixKey',25,'bb26','bb27','inverted true = true'),
        ('keyCompare',18,'bb19','bb21','rev true = true'),
        ('compareRows',25,'bb32','bb26','tie false false false true = .unchanged'),
        ('compareRows',26,'bb33','bb27','tie true true false false = .unchanged'),
        ('compareRows',27,'bb33','bb28','tie true false true false = .unchanged'),
        ('compareRows',28,'bb29','bb30','tie true false false true = .backward')])
