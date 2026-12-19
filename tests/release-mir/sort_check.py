"""Project mode selection, first disorder and diagnostic failures in sort -c."""
import re
from compose import require
from launch_path import group,project,verify


def extract(c):
    p = c['sort']
    def trace(code,start,tests,labels,ends):
        return project(code,tests,labels,start,{pc:'[.'+event+']' for pc,event in ends.items()})
    modes = []
    for start,size in ((50,5),(56,6),(63,14)):
        word = []
        for i in range(size):
            byte,dest = re.findall(r'\[(\d+): bb(\d+), otherwise: bb49\]',p[start+i][-1])[0]
            word.append(int(byte))
            if i+1<size:
                require(int(dest),start+i+1)
        quiet, = re.findall(r'_60 = const (true|false);',p[int(dest)][0])
        modes.append(f'if s == {word} then some {quiet} else ')
    return dict(
        mode=''.join(modes)+'none',
        entry=trace(p,86,{86:'check',88:'named',90:'merge',94:('one',1,0),100:'pinFailed',106:'openFailed'},
                    {98:'pin',104:'openFile'},{148:'other',91:'conflict',95:'arity',102:'fail',108:'fail',107:'ready'}),
        first=trace(p,112,{114:'failed',115:'live'},{112:'read'},{116:'fail',118:'done',119:'again'}),
        more=trace(p,120,{122:'failed',123:'live'},{120:'read'},{124:'fail',147:'done',128:'compare'}),
        invalid=project(p,{130:'greater',132:'unique',134:'equal'},{},130,{136:'true',145:'false'}),
        reject=trace(p,136,{136:'quiet',139:'failed'},{137:'diagnostic'},{143:'disorder',141:'fail'}),
        finish=trace(c['runSort'],0,{1:'failed'},{5:'report',7:'newline'},{4:'done',9:'error'}))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn sort::run(' in p.read_text()]
    c,_ = group([app],None,'OrderTools',2,__name__,{'runSort','sort'}.__contains__)
    for pc,part in ((32,'99: bb34, 67: bb34'),(34,'_35 = const true'),
                    (34,'5: bb50, otherwise: bb55'),(55,'6: bb56, otherwise: bb62'),
                    (62,'14: bb63, otherwise: bb49'),(49,'invalid check mode'),
                    (91,'check conflicts'),(95,'check requires one input'),(98,'confine('),(104,'Operand::open('),
                    (112,'Records::next('),(120,'Records::next('),(128,'Order::compare('),
                    (129,'promoted[1]'),(132,'_19.4: bool'),(133,'promoted[0]'),
                    (137,'input is not in order'),(137,'write_fd(const 2_i32'),(143,'exit(const 1_i32'),
                    (145,'::swap::')):
        require((pc,part in ' '.join(c['sort'][pc])),(pc,True))
    changes = [
        ((77,0),'false','true','mode (word "diagnose-first") = some false'),
        ((78,0),'true','false','mode (word "quiet") = some true'),
        (61,'bb78','bb77','mode (word "silent") = some true'),
        (86,'bb87','bb148','entry true false false true false false = [.pin,.openFile,.ready]'),
        (88,'bb89','bb90','entry true true false true false false = [.conflict]'),
        (90,'bb91','bb93','entry true false true true false false = [.conflict]'),
        (94,'bb95','bb97','entry true false false false false false = [.arity]'),
        (100,'bb102','bb101','entry true false false true true false = [.pin,.fail]'),
        (106,'bb108','bb107','entry true false false true false true = [.pin,.openFile,.fail]'),
        (114,'bb116','bb115','first true false = [.read,.fail]'),
        (115,'bb118','bb119','first false false = [.read,.done]'),
        (122,'bb124','bb123','more true false = [.read,.fail]'),
        (123,'bb147','bb126','more false false = [.read,.done]'),
        (130,'bb131','bb132','invalid true false false = true'),
        (132,'bb145','bb133','invalid false false true = false'),
        (134,'bb135','bb144','invalid false true true = true'),
        (136,'bb143','bb137','reject true false = [.disorder]'),
        (139,'bb141','bb140','reject false true = [.diagnostic,.fail]')]
    verify(arch,out,'SortCheck',c,{},extract,'methods',[('sort',*r) for r in changes]+[
        ('runSort',1,'bb3','bb4','finish true = [.report,.newline,.error]')])
