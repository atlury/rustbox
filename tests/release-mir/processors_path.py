"""Follow installation and affinity samples through the --all branch."""
import re
from abi import graph
from compose import require
from launch_path import group, project, verify
from values import bodies, instructions


def extract(c):
    s,i,p,n = (c[k] for k in ('confine','installed','presentCount','nproc'))
    def number(code,pc,kind):
        value, = re.findall(r'const (\d+)_'+kind,' '.join(code[pc]))
        return value
    def slot(line):
        field, = re.findall(r'\.(\d+): \[usize; 2\]',line)
        return field
    def sample(pc):
        call, = re.findall(r'= (available|installed)\(\)',s[pc][-1])
        return call
    def sampleSlot(key):
        return {'_93':sample(84),'_94':sample(85)}[key]
    require('promoted[3]' in s[82][-1],True)
    require('const b"/sys/devices/system/cpu/present"' in i[0][0],True)
    require('move _59)' in n[45][-1],True)
    require(n[45][1],'_59 = copy _11;')
    require(n[76][0],'_0 = copy ((_91 as Err).0: i32);')
    require('Add(copy _0, move _30)' in p[36][3],True)
    require('Sub(move _31, copy _24)' in p[36][2],True)
    require('const 10_u8' in p[26][0],True)
    return dict(
        samples='['+','.join('.'+sampleSlot(k) for k in re.findall(r'move (_\d+)',s[86][0]))+']',
        slots='['+slot(s[86][0])+','+slot(c['lookup'][2][0])+']',
        setup=project(s,{83:'requested'},{84:'available',85:'installed',86:'save'},83,{88:'[.ready]'}),
        acquire=project(i,{2:'openError',6:'readError',3:0,18:1},
            {0:'pin',1:'openFile',4:'unknown',5:'read',8:'unknown',9:'count',11:'drop',13:'drop'}),
        limit=number(i,5,'usize'),maximum=number(p,18,'usize'),increment=number(p,36,'usize'),
        failures='['+','.join(number(i,pc,'usize') for pc in (4,8))+']',
        eof=project(p,{6:'complete'},{38:'finish',39:'unknown'},6),
        step=project(p,{5:'complete',8:1,12:1,18:'overflow'},
                     {7:'unknown',10:'multiply',17:'add',19:'unknown',20:'digit'},5,{2:'[.next]'}),
        end=project(p,{11:10,13:'digit',31:'overlap',33:'backward'},
                    {9:'unknown',26:'range',35:'unknown',36:'sum',37:'reset'},11,{2:'[.next]'}),
        option=project(n,{11:256},{21:'selectAll'},11,{37:'[.next]',20:'[.ignore]'}),
        flag=re.search(r'const (true|false)',n[21][0])[1],
        run=project(n,{46:'all',47:('empty',0,1),54:'all',66:'subtract',75:'failed'},
                    {45:'get',48:'error',50:'diag',52:'fail',67:'sub',68:'floor',71:'format',
                     74:'send',76:'fail',77:'success'},45,{55:'[.env]'}),
        codes='['+','.join(number(n,pc,'i32') for pc in (52,74,77))+']',
        floor=number(n,68,'u64'))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn nproc::run(' in p.read_text()]
    c,hits = group([port],None,'Operands',1,__name__,{'nproc'}.__contains__)
    keys = {'confine','installed','presentCount'}
    code,more = group(files,arch,'Platform',len(keys),__name__,keys.__contains__)
    c.update(code)
    hits.update(more)
    system, = [p for p in files if p.name.startswith('rustbox_sys-')]
    text = system.read_text()
    (pos,sig,body), = [b for b in bodies(text) if '::nproc(_1: &Sys, _2: bool)' in b[1]]
    require(graph(body),"""_3 = <usize as From<bool>>::from(move _2) -> [return: bb1, unwind unreachable];
_4 = Lt(copy _3, const 2_usize); assert(move _4, "index out of bounds: the length is {} but the index is {}", const 2_usize, copy _3) -> [success: bb2, unwind unreachable];
_0 = copy ((*_1).18: [usize; 2])[_3]; return;""")
    c['lookup'] = instructions(body)
    hits[system.name,text.count('\n',0,pos)+1,sig] = __name__,'lookup'
    verify(arch,out,'ProcessorsPath',c,hits,extract,'confine',changes)
    return hits


changes = (
    ('confine',83,'bb84','bb87','setup true = [.available,.installed,.save,.ready]'),
    # The previous implementation returned the affinity count in both slots.
    ('confine',85,'installed()','available()','pick true = some .installed'),
    ('confine',(86,0),'_94','_93','pick true = some .installed'),
    ('confine',(86,0),'_93','_94','pick false = some .available'),
    ('lookup',(2,0),'.18:','.17:','slots = [18,18]'),
    ('installed',2,'bb18','bb3','acquire true false = [.pin,.openFile,.unknown,.drop]'),
    ('installed',5,'65536','65535','limit = 65536'),
    ('installed',6,'bb8','bb7','acquire false true = [.pin,.openFile,.read,.unknown,.drop]'),
    ('installed',(8,0),'0_usize','1_usize','failures = [0,0]'),
    ('presentCount',5,'bb7','bb8','step true false = [.unknown]'),
    ('presentCount',6,'bb39','bb38','eof false = [.unknown]'),
    ('presentCount',13,'bb28','bb27','closeRange false false false = [.unknown]'),
    ('presentCount',18,'bb19','bb20','step false true = [.multiply,.add,.unknown]'),
    ('presentCount',(18,1),'2147483647','2147483648','maximum = 2147483647'),
    ('presentCount',31,'bb32','bb33','closeRange true true false = [.range,.unknown]'),
    ('presentCount',33,'bb34','bb36','closeRange true false true = [.range,.unknown]'),
    ('presentCount',(36,0),'1_usize','0_usize','increment = 1'),
    ('nproc',11,'bb21','bb20','option = [.selectAll,.next]'),
    ('nproc',(21,0),'true','false','flag = true'),
    ('nproc',47,'bb48','bb53','run true true false false = [.get,.error,.diag,.fail]'),
    ('nproc',(52,0),'1_i32','0_i32','codes = [1,1,0]'),
    ('nproc',54,'bb66','bb55','run true false true false = [.get,.sub,.format,.send,.success]'),
    ('nproc',54,'bb55','bb66','run false false true false = [.get,.env]'),
    ('nproc',66,'bb67','bb68','run true false true false = [.get,.sub,.format,.send,.success]'),
    ('nproc',(68,0),'1_u64','0_u64','floor = 1'),
    ('nproc',75,'bb76','bb77','run true false false true = [.get,.floor,.format,.send,.fail]'))
