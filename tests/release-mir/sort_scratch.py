"""Read the two scratch descriptors, run boundaries and pass transitions from release MIR."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    def path(name,start,tests,events,ends):
        return project(c[name],tests,events,start,{i:'[.'+e+']' for i,e in ends.items()})
    def runs(start,tests,events,ends):
        return path('useScratch',start,tests,events,ends)
    def width(pc):
        n, = re.findall(r'const (\d+)_usize',' '.join(c['useScratch'][pc]))
        return n
    # The cursor closure borrows the source slot. Track both variables
    # across the swap before the loop revisits the closure.
    loop = c['useScratch']
    sides = {'_148':'a','_149':'b'}
    def slot(pc,pattern):
        n, = re.findall(pattern,' '.join(loop[pc]))
        return sides[n]
    return dict(
        source=slot(121,r'_151 = &(_\d+);'),
        target=slot(142,r'_183 = copy (_\d+);'),
        nextA=slot(151,r'_195 = &mut (_\d+);'),
        nextB=slot(151,r'_194 = &mut (_\d+);'),
        batchRow=path('batch',13,{15:'failed'},{13:'row'},{16:'next',17:'fail'}),
        mergeRow=path('merge',61,{63:'failed'},{61:'row'},{64:'next',65:'fail'}),
        seed=path('merge',18,{20:'failed'},{18:'read'},{21:'next',22:'fail'}),
        refill=path('merge',75,{77:'failed'},{75:'read'},{78:'next',79:'fail'}),
        create=path('prepareSortPath',1,{2:'failed',4:('unsupported',95,0),10:'bad'},
                    {1:'openFile',6:'memory'},{11:'fail',13:'ready'}),
        pair=path('prepareSortArg',0,{2:'first',8:'second'},{0:'openFile',4:'openFile',11:'closeFile'},
                  {5:'fail',9:'ready',13:'fail'}),
        read=path('readRun',1,{1:'requested',6:'failed',8:'positive'},{4:'read'},
                  {2:'eof',9:'fail',11:'shortRun',13:'advance'}),
        row=path('row',0,{3:'full',6:'failed'},{0:'data',1:'separator',4:'flush'},{9:'fail',12:'ok'}),
        flush=path('flush',0,{0:'disk',6:'failed',12:'failed'},{4:'output',10:'write'},{8:'fail',14:'fail',16:'clear'}),
        spill=runs(65,{66:'full',68:'empty',72:'denied',78:'failed'},{70:'disk',76:'batch',79:'push'},
                   {74:'fail',80:'fail',85:'keep'}),
        copied=runs(40,{41:'failed',42:'live',48:'bad',54:'bad'},{46:'row',52:'flush'},
                    {39:'again',43:'fail',50:'fail',55:'push',56:'fail'}),
        finish=runs(102,{102:'empty',107:'denied',108:'merge',114:'failed'},{105:'disk',112:'batch',118:'push'},
                    {103:'inlineBatch',109:'fail',116:'fail',120:'ready'}),
        select=runs(122,{122:'small'},{},{126:'finalMerge',132:'chunks'}),
        step=runs(136,{136:'more',145:'failed'},{143:'merge',149:'push',151:'swap'},
                  {121:'again',135:'next',147:'fail'}),
        limit=width(122),chunk=width(132))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn sort::run(' in p.read_text()]
    c,_ = group([app],None,'SortScratch',2,__name__)
    for title,target,names in [('OrderTools',None,{'readRun','useScratch','merge','batch'}),
                               ('Platform',arch,{'prepareSortArg','prepareSortPath'})]:
        parts,_ = group(files if target else [app],target,title,len(names),__name__,names.__contains__)
        c.update(parts)
    for name,pc,s in [('prepareSortArg',9,'[move _7, copy _19]'),('prepareSortPath',1,'const 384_u32'),
                      ('prepareSortPath',6,'const 1_u32'),('readRun',0,'Ord>::min('),('readRun',13,'= Add('),
                      ('useScratch',66,'= Ge('),('useScratch',120,'_148 = const First; _149 = const Second;'),
                      ('useScratch',121,'_151 = &_148'),('useScratch',122,'= Le('),('useScratch',131,'const 0_i64'),
                      ('useScratch',142,'_183 = copy _149'),('useScratch',151,'swap::<ScratchSide>')]:
        require((name,pc,s in ' '.join(c[name][pc])),(name,pc,True))
    changes = [
        ('batch',15,'bb17','bb16','batchRow true = [.row,.fail]'),
        ('merge',63,'bb65','bb64','mergeRow true = [.row,.fail]'),
        ('merge',20,'bb22','bb21','seed true = [.read,.fail]'),
        ('merge',77,'bb79','bb78','refill true = [.read,.fail]'),
        ('prepareSortPath',4,'95:','94:','create true true false = [.openFile,.memory,.ready]'),
        ('prepareSortPath',10,'bb11','bb13','create true false true = [.openFile,.fail]'),
        ('prepareSortArg',2,'bb5','bb4','pair true false = [.openFile,.fail]'),
        ('prepareSortArg',8,'bb10','bb9','pair false true = [.openFile,.openFile,.closeFile,.fail]'),
        ('readRun',1,'bb2','bb3','readRun false false false = [.eof]'),
        ('readRun',6,'bb9','bb8','readRun true true false = [.read,.fail]'),
        ('readRun',8,'bb11','bb13','readRun true false false = [.read,.shortRun]'),
        ('row',3,'bb4','bb11','row true false = [.data,.separator,.flush,.ok]'),
        ('row',6,'bb9','bb8','row true true = [.data,.separator,.flush,.fail]'),
        ('flush',0,'bb2','bb3','flush true false = [.write,.clear]'),
        ('flush',6,'bb8','bb7','flush false true = [.output,.fail]'),
        ('flush',12,'bb14','bb13','flush true true = [.write,.fail]')]
    for pc,old,new,w in [
        (66,'bb84','bb67','spill false false true true = [.keep]'),
        (68,'bb69','bb70','spill true true true true = [.keep]'),
        (72,'bb74','bb73','spill true false true false = [.disk,.fail]'),
        (78,'bb80','bb79','spill true false false true = [.disk,.batch,.fail]'),
        (41,'bb43','bb42','copied true false false = [.fail]'),
        (48,'bb50','bb49','copied false true true = [.row,.fail]'),
        (54,'bb56','bb55','copied false false true = [.flush,.fail]'),
        (102,'bb103','bb105','finish true true false false = [.inlineBatch]'),
        (107,'bb109','bb108','finish false true true false = [.disk,.fail]'),
        (108,'bb120','bb111','finish false false true false = [.disk,.ready]'),
        (114,'bb116','bb115','finish false false false true = [.disk,.batch,.fail]'),
        ((121,0),'_148','_149','files false true = (false,true)'),
        ((142,0),'_149','_148','files false true = (false,true)'),
        ((151,3),'_149','_148','sides false true 1 = (true,false)'),
        (122,'bb123','bb128','choose 32 = [.finalMerge]'),
        ((122,0),'32_usize','33_usize','choose 33 = [.chunks]'),
        (132,'32_usize','1_usize','count 33 = 2'),
        (136,'bb138','bb137','step false false = [.swap,.again]'),
        (145,'bb147','bb146','step true true = [.merge,.fail]'),
        (146,'bb149','bb135','step true false = [.merge,.push,.next]')]:
        changes.append(('useScratch',pc,old,new,w))
    verify(arch,out,'SortScratch',c,{},extract,'descriptors',changes)
