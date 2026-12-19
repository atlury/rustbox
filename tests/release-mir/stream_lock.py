"""Follow the stream output lock mode and propagate contention before staging."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    def mode(name):
        value, = re.findall(r'sorted::<.*>\(move _\d+, const (\d+)_i32,',c[name][1][-1])
        return value
    return dict(
        sort=mode('sortOutput'),uniq=mode('filterOutput'),
        attempt=project(c['lockDirectory'],{2:('acquired',0,1),5:('interrupted',4,11)}, {},2,
                        {3:'.stage',6:'.fail',1:'.retry'}),
        directory=project(c['lockDir'],{7:'failed'},{},7,{9:'.stage',10:'.fail'}),
        publication=project(c['sorted'],{14:'failed'},{},14,{18:'.stage',16:'.fail'}))


def validate(arch,files,out):
    syslib, = [p for p in files if p.name.startswith('rustbox_sys-') and 'fn paths::' in p.read_text()]
    names = {'sortOutput','filterOutput','sorted','lockDir','lockDirectory'}
    c,_ = group([syslib],arch,'Platform',len(names),__name__,names.__contains__)
    for name,pc,part in [('sorted',12,'rewrite::locked_dir(const -100_i32, move _12, move _2)'),
                         ('lockDir',5,'lock_directory(move _11, move _3)'),
                         ('lockDirectory',1,'flock(move _4, copy _2)'),
                         ('lockDirectory',6,'lock output directory'),('lockDirectory',7,'::Err('),
                         ('lockDir',10,'::from_residual('),('sorted',16,'::from_residual('),
                         ('sorted',18,'rewrite::prepare_output(')]:
        require(part in ' '.join(c[name][pc]),True)
    verify(arch,out,'Pipeline',c,{},extract,'flags',[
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
