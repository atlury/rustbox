"""Check stream output locking and the input guard for sort merges."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    def mode(name):
        value, = re.findall(r'sorted::<.*>\(move _\d+, const (\d+)_i32,',c[name][1][-1])
        return value
    def message(name,pc):
        text, = re.findall(r'failure\(const ("[^"]*")\)',c[name][pc][-1])
        return 'some '+text
    m = c['useScratch']
    return dict(
        pin=project(c['pinDir'],{10:'failed'},{},10,{11:message('pinDir',11),13:'none'}),
        chmod=project(c['sorted'],{30:'failed'},{},30,{31:message('sorted',31),33:'none'}),
        normalize=project(c['sort'],{148:'merge'},{},148,{149:'true',151:'false'}),
        fresh=re.fullmatch(r'_128 = const (true|false);',c['sort'][149][0])[1],
        retain=project(c['mergeStdin'],{1:'named'},{},0,{2:'(true,available)',3:'(available,false)'}),
        guard=project(c['mergeInput'],{0:'merge',2:'stdout'},{},0,{3:'true',4:'false'}),
        direct=project(m,{4:'merge',6:'small'},{},4,{7:'true',19:'false'}),
        collected=project(m,{12:'failed'},{},9,{14:'true',15:'false'}),
        opened=project(m,{26:'failed'},{},23,{27:'true',28:'false'}),
        sort=mode('sortOutput'),uniq=mode('filterOutput'),
        attempt=project(c['lockDirectory'],{2:('acquired',0,1),5:('interrupted',4,11)}, {},2,
                        {3:'.stage',6:'.fail',1:'.retry'}),
        directory=project(c['lockDir'],{7:'failed'},{},7,{9:'.stage',10:'.fail'}),
        publication=project(c['sorted'],{14:'failed'},{},14,{18:'.stage',16:'.fail'}))


def validate(arch,files,out):
    syslib, = [p for p in files if p.name.startswith('rustbox_sys-') and 'fn paths::' in p.read_text()]
    names = {'pinDir','sortOutput','filterOutput','sorted','lockDir','lockDirectory'}
    c,_ = group([syslib],arch,'Platform',len(names),__name__,names.__contains__)
    for name,pc,part in [('sorted',12,'rewrite::locked_dir(const -100_i32, move _12, move _2)'),
                         ('lockDir',5,'lock_directory(move _11, move _3)'),
                         ('lockDirectory',1,'flock(move _4, copy _2)'),
                         ('lockDirectory',6,'lock output directory'),('lockDirectory',7,'::Err('),
                         ('lockDir',10,'::from_residual('),('sorted',16,'::from_residual('),
                         ('sorted',18,'rewrite::prepare_output(')]:
        require(part in ' '.join(c[name][pc]),True)
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn sort::run(' in p.read_text()]
    for title,names in [('OrderTools',{'sort','useScratch'}),('MergeInput',{'mergeInput','mergeStdin'})]:
        parts,_ = group([app],None,title,len(names),__name__,names.__contains__)
        c.update(parts)
    for name,pc,part in [('sort',152,'merge_only: copy _139, name: copy _140'),
                         ('sort',149,'stdin_available: copy _132'),('sort',149,'::retain::'),
                         ('mergeStdin',0,'::ne('),('mergeStdin',2,'_0 = const true'),
                         ('mergeStdin',3,'::take::<bool>('),
                         ('useScratch',4,'merge_only: copy _198, name: copy _199'),
                         ('useScratch',6,'Le(move _19, const 32_usize)'),
                         ('useScratch',9,'(move _24, copy _16)'),('useScratch',10,'::collect::'),
                         ('useScratch',14,'merge_k::<Reader>'),('useScratch',15,'::from_residual('),
                         ('useScratch',23,'_41 = &_16'),('useScratch',27,'Records::new('),
                         ('useScratch',28,'::from_residual('),('mergeInput',1,'::is_none('),
                         ('mergeInput',3,'filter_input(move _2)'),('mergeInput',4,'Operand::open(move _2)')]:
        require(part in ' '.join(c[name][pc]),True)
    verify(arch,out,'Pipeline',c,{},extract,'flags',[
        ('pinDir',11,'pin directory','pin archive directory','pin true = some "pin directory"'),
        ('sorted',31,'set output mode','set sort output mode','chmod true = some "set output mode"'),
        ('pinDir',10,'bb11','bb13','pin true = some "pin directory"'),
        ('sorted',30,'bb31','bb33','chmod true = some "set output mode"'),
        ('sort',148,'bb149','bb151','normalize true = true'),
        ('sort',148,'bb151','bb149','normalize false = false'),
        ('sort',(149,0),'true','false','fresh = true'),
        ('mergeStdin',1,'bb3','bb2','retain false false = (false,false)'),
        ('mergeStdin',1,'bb2','bb3','retain true false = (true,false)'),
        ('mergeInput',0,'bb1','bb4','guard true true = true'),
        ('mergeInput',0,'bb4','bb1','guard false true = false'),
        ('mergeInput',2,'bb3','bb4','guard true true = true'),
        ('mergeInput',2,'bb4','bb3','guard true false = false'),
        ('useScratch',4,'bb19','bb5','direct false true = false'),
        ('useScratch',6,'bb18','bb7','direct true false = false'),
        ('useScratch',12,'bb15','bb14','proceed true true = false'),
        ('useScratch',26,'bb28','bb27','proceed false true = false'),
        ('sortOutput',1,'const 6_i32','const 2_i32','contended true = .fail'),
        ('filterOutput',1,'const 6_i32','const 2_i32','contended false = .fail'),
        ('lockDirectory',2,'bb3','bb4','attempt true false = .stage'),
        ('lockDirectory',2,'bb4','bb3','contended false = .fail'),
        ('lockDirectory',5,'bb8','bb6','attempt false true = .retry'),
        ('lockDirectory',5,'bb6','bb8','contended true = .fail'),
        ('lockDir',7,'bb10','bb9','contended true = .fail'),
        ('lockDir',7,'bb9','bb10','directory false = .stage'),
        ('sorted',14,'bb16','bb15','contended false = .fail'),
        ('sorted',14,'bb15','bb16','publication false = .stage')])
