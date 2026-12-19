"""Follow processor samples, quota traversal and OpenMP bounds to output."""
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
        call, = re.findall(r'= (quota_count|available|installed)\(\)',s[pc][-1])
        return 'available' if call=='quota_count' else 'raw' if call=='available' else call
    def sampleSlot(key):
        return {'_94':sample(87),'_95':sample(88)}[key]
    require('promoted[3]' in s[85][-1],True)
    require('const b"/sys/devices/system/cpu/present"' in i[0][0],True)
    require('processors::count(move _5)' in i[4][-1],True)
    reader, = re.findall(r'= (cpu_input|read_limited)\(move _3,',i[0][-1])
    # The descriptor checked by stat must be the one reopened for reading.
    file = c['cpuInput']
    require('_9 = copy (_3.0: i32);' in file[4] and 'stat(move _9)' in file[4][-1],True)
    require('stream::reopen(move _14)' in file[11][-1],True)
    require('read_limited(move _12, move _2)' in file[15][-1],True)
    require('move _59)' in n[45][-1],True)
    require(n[45][1],'_59 = copy _11;')
    require(n[75][0],'_0 = copy ((_89 as Err).0: i32);')
    require('Add(copy _0, move _30)' in p[36][3],True)
    require('Sub(move _31, copy _24)' in p[36][2],True)
    require('const 10_u8' in p[26][0],True)
    q,h,l,t = (c[k] for k in ('quotaCount','hierarchy','cpuLimit','threads'))
    def method(code,pc):
        op, = re.findall(r'as Ord>::(min|max)\(',code[pc][-1])
        return op
    def adjustment(index):
        return re.search(r'const (\d+)_usize',l[25][index])[1]
    def mode(key):
        return re.search(r'const (true|false)',c[key][1][-1])[1]
    require('affinity_count()' in q[0][-1] and q[4][0]=='_0 = const 0_usize;',True)
    require('const b"/proc/self/cgroup"' in q[5][0],True)
    require('const b"/sys/fs/cgroup"' in h[5][-1],True)
    require('const b"/cpu.max"' in h[37][1],True)
    require('Div(move _30, copy _14)' in l[25][1],True)
    require('Sub(copy _26,' in l[25][0] and 'Add(const' in l[25][2],True)
    require('move _2, move _40' in h[45][-1],True)
    require('const b"OMP_NUM_THREADS"' in n[56][1],True)
    require('const b"OMP_THREAD_LIMIT"' in n[59][1],True)
    base, = re.findall(r'::(?:max|min)\(move (_\d+), move _66',n[62][-1])
    require('move _77, move _71' in n[63][-1],True)
    d = c['strict']
    def event(tag):
        return project(n,{9:tag,11:257,34:'valid'},
                       {12:'version',13:'help',15:'send',18:'send',22:'parse',
                        31:'diag',33:'fail',35:'save'},9,{7:'[.next]'})
    require('const Permute' in n[1][-1] and 'promoted[1]' in n[1][0],True)
    require(n[35][0],'_45 = copy ((_46 as Some).0: u64);')
    require(n[66][0],'_78 = Sub(move _76, move _45);')
    require('saturating_mul(move _28' in d[26][-1] and 'saturating_add(move _29' in d[28][-1],True)
    return dict(
        start=project(n,{2:'failed'},{1:'parse',4:'fail',5:'init'},1,{7:'[.next]'}),
        defaults='['+str(int('true' in n[5][2]))+','+number(n,5,'u64')+']',
        exitCodes='['+','.join(number(n,pc,'i32') for pc in (1,15,18,33,44))+']',
        ignored=event(0),help=event(1),version=event(2),
        tail=project(n,{39:'extra'},{38:'first',42:'diag',44:'fail'},10,{45:'[.get]'}),
        space=project(d,{4:'white'},{5:'advance'},4,{1:'[.next]',8:'[.sign]'}),
        sign=project(d,{8:'more',10:('plus',43,0)},{11:'advance'},8,{14:'[.digit]'}),
        initial=project(d,{14:'endOfInput',18:'digit'},{19:'init',21:'unknown'},14,{22:'[.next]'}),
        accumulate=project(d,{22:'more',25:'digit'},
                           {26:'multiply',27:'unknown',28:'add',29:'advance',30:'save'},22,
                           {29:'[.advance,.next]'}),
        increments='['+','.join(number(d,pc,'usize') for pc in (5,11,29))+']',
        radix=number(d,26,'u64'),zero=number(d,28,'u8'),
        samples='['+','.join('.'+sampleSlot(k) for k in re.findall(r'move (_\d+)',s[89][0]))+']',
        slots='['+slot(s[89][0])+','+slot(c['lookup'][2][0])+']',
        setup=project(s,{86:'requested'},{87:'available',88:'installed',89:'save'},86,{91:'[.ready]'}),
        acquire=project(i,{1:'failed'},{0:'cpuFile' if reader=='cpu_input' else 'read',
                                        3:'unknown',4:'count',5:'drop'}),
        limit=number(i,0,'usize'),maximum=number(p,18,'usize'),increment=number(p,36,'usize'),
        failure=number(i,3,'usize'),samePin=str(file[11][0]=='_14 = &_3;').lower(),
        eof=project(p,{6:'complete'},{38:'finish',39:'unknown'},6),
        step=project(p,{5:'complete',8:1,12:1,18:'overflow'},
                     {7:'unknown',10:'multiply',17:'add',19:'unknown',20:'digit'},5,{2:'[.next]'}),
        end=project(p,{11:10,13:'digit',31:'overlap',33:'backward'},
                    {9:'unknown',26:'range',35:'unknown',36:'sum',37:'reset'},11,{2:'[.next]'}),
        option=project(n,{11:256},{21:'selectAll'},11,{37:'[.next]',20:'[.ignore]'}),
        flag=re.search(r'const (true|false)',n[21][0])[1],
        pin=project(c['cpuInput'],{1:'missing',5:'statErr',9:('regular',32768,0),12:'openErr',13:0,24:1},
                    {0:'pin',3:'error',4:'stat',8:'error',10:'error',11:'openFile',14:'error',
                     15:'read',16:'drop',19:'drop'}),
        membership=project(q,{1:'unavailable',6:'failed',8:('absent',2,0)},
                           {0:'raw',5:'read',9:'unknown',10:'finish'},stops={4:'[.unknown]',11:'[.scan]'}),
        select=project(q,{31:'partialLine',33:'unified'},{32:'unknown',34:'finish',35:'walk'},31),
        visit=project(h,{40:'failed',41:('absent',2,0),48:'root',49:('invalid',0,1)},
                      {39:'read',42:'unknown',44:'parse',45:'combine',51:'finish',52:'truncate'},
                      39,{54:'[.ascend]'}),
        ascend=project(h,{55:'longer',58:'slash'},{56:'pop'},55,{54:'[.next]',36:'[.read]'}),
        limits='['+number(q,5,'usize')+','+number(h,39,'usize')+']',
        reduce=method(h,45),
        parse=project(l,{15:('periodZero',0,1),19:'unlimited',23:('quotaZero',0,1)},
                      {16:'unknown',20:'unlimited',24:'unknown',25:'round'},15),
        minus=adjustment(0),plus=adjustment(2),
        decimal=project(c['positive'],{7:'digit',8:'overflow'},{9:'unknown',10:'unknown',11:'add'},
                        7,{2:'[.next]'}),
        modes='['+mode('minimum')+','+mode('maximumMode')+']',
        consume=project(t,{14:'overflow'},{15:'unknown',16:'add'},14,{9:'[.next]'}),
        field=project(t,{19:('zero',0,1),22:'first'},{20:'unknown',23:'save'},19,{26:'[.next]'}),
        separator=project(t,{33:'done',35:'allowList',37:('comma',44,0)},
                          {34:'finish',39:'unknown',40:'advance'},33,{1:'[.next]'}),
        base={'_76':'available','_66':'minimum'}[base],lower=method(n,62),upper=method(n,63),
        run=project(n,{46:('empty',0,1),47:'all',55:'all',65:'subtract',74:'failed'},
                    {45:'get',48:'installedError',49:'availableError',52:'diag',54:'fail',
                     56:'minimum',59:'maximum',62:'raise',63:'cap',66:'sub',67:'floor',70:'format',
                     73:'send',75:'fail',76:'success'},45),
        codes='['+','.join(number(n,pc,'i32') for pc in (54,73,76))+']',
        floor=number(n,67,'u64'))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn nproc::run(' in p.read_text()]
    c,hits = group([port],None,'Operands',3,__name__,{'nproc','threads','strict'}.__contains__)
    text = port.read_text()
    spec, = re.findall(r"^const nproc::SPECS: \[OptSpec<'_>; 2\] = \{\n(.*?)^\}",text,re.M|re.S)
    require([line.strip() for line in spec.splitlines() if line.strip().startswith('_')],[
        '_3 = const "all";','_2 = &(*_3);',
        "_1 = OptSpec::<'_>::long_flag(move _2, const ports::nproc::ALL_OPTION) -> [return: bb1, unwind: bb3];",
        '_6 = const "ignore";','_5 = &(*_6);',
        "_4 = OptSpec::<'_>::long_req(move _5, const ports::nproc::IGNORE_OPTION) -> [return: bb2, unwind: bb3];",
        '_0 = [move _1, move _4];'])
    for name,tag in [('ALL_OPTION',256),('IGNORE_OPTION',257)]:
        require(text.count(f'const {name}: i32 = const {tag}_i32;'),1)
    for index,name in enumerate(('minimum','maximumMode')):
        (pos,sig,body), = [b for b in bodies(text) if b[1].startswith('fn nproc::run::{closure#%d}('%index)]
        require(graph(body),"""_4 = &_2; _3 = <alloc::vec::Vec<u8> as Deref>::deref(move _4) -> [return: bb1, unwind unreachable];
_0 = parse_omp_threads(move _3, const %s) -> [return: bb2, unwind unreachable];
drop(_2) -> [return: bb3, unwind unreachable];
return;"""%('false' if index else 'true'))
        c[name] = instructions(body)
        hits[port.name,text.count('\n',0,pos)+1,sig] = __name__,name
    keys = {'confine','installed','presentCount','cpuInput','positive','cpuLimit','hierarchy','quotaCount'}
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
    ('nproc',2,'bb4','bb5','start true = [.parse,.fail]'),
    ('nproc',(5,2),'false','true','defaults = [0,0]'),
    ('nproc',(5,3),'0_u64','1_u64','defaults = [0,0]'),
    ('nproc',9,'bb13','bb12','help = [.help,.send]'),
    ('nproc',9,'bb12','bb13','version = [.version,.send]'),
    ('nproc',11,'bb20','bb37','ignored true = [.parse,.save,.next]'),
    ('nproc',15,'1_i32','0_i32','exitCodes = [1,1,1,1,1]'),
    ('nproc',18,'1_i32','0_i32','exitCodes = [1,1,1,1,1]'),
    ('nproc',34,'bb36','bb35','ignored false = [.parse,.diag,.fail]'),
    ('nproc',39,'bb40','bb45','tail true = [.first,.diag,.fail]'),
    ('strict',4,'bb5','bb6','space true = [.advance,.next]'),
    ('strict',10,'43:','45:','sign true true = [.advance,.digit]'),
    ('strict',14,'bb15','bb16','initial true true = [.unknown]'),
    ('strict',18,'bb20','bb19','initial false false = [.unknown]'),
    ('strict',22,'bb30','bb23','accumulate false true = [.save]'),
    ('strict',25,'bb27','bb26','accumulate true false = [.unknown]'),
    ('strict',26,'10_u64','11_u64','radix = 10'),
    ('strict',(28,0),'48_u8','49_u8','zero = 48'),
    ('strict',(29,0),'1_usize','0_usize','increments = [1,1,1]'),
    ('confine',86,'bb87','bb90','setup true = [.available,.installed,.save,.ready]'),
    # The previous implementation returned the affinity count in both slots.
    ('confine',87,'quota_count()','available()','pick false = some .available'),
    ('confine',88,'installed()','available()','pick true = some .installed'),
    ('confine',(89,0),'_95','_94','pick true = some .installed'),
    ('confine',(89,0),'_94','_95','pick false = some .available'),
    ('lookup',(2,0),'.18:','.17:','slots = [18,18]'),
    ('installed',0,'cpu_input','read_limited','acquire true = [.cpuFile,.unknown]'),
    ('installed',0,'65536','65535','limit = 65536'),
    ('installed',1,'bb3','bb2','acquire true = [.cpuFile,.unknown]'),
    ('installed',(3,0),'0_usize','1_usize','failure = 0'),
    ('cpuInput',(11,0),'&_3','&_6','samePin = true'),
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
    ('cpuInput',9,'bb10','bb11','pin false false false false = [.pin,.stat,.error,.drop]'),
    ('cpuInput',12,'bb24','bb13','pin false false true true = [.pin,.stat,.openFile,.error,.drop]'),
    ('quotaCount',1,'bb3','bb2','membership true false false = [.raw,.unknown]'),
    ('quotaCount',8,'bb9','bb10','membership false true false = [.raw,.read,.unknown]'),
    ('quotaCount',31,'bb32','bb33','select true false = [.unknown]'),
    ('quotaCount',33,'bb35','bb34','select false true = [.walk]'),
    ('hierarchy',41,'bb42','bb48','visit true false true false = [.read,.unknown]'),
    ('hierarchy',48,'bb49','bb51','visit false false false false = [.read,.parse,.combine,.truncate,.ascend]'),
    ('hierarchy',55,'bb56','bb61','ascend true false = [.pop,.next]'),
    ('hierarchy',58,'bb59','bb60','ascend true true = [.pop,.read]'),
    ('hierarchy',45,'::min','::max','clamp 2 1 = 1'),
    ('positive',8,'bb10','bb11','decimal true true = [.unknown]'),
    ('cpuLimit',15,'bb16','bb17','parse true true false = [.unknown]'),
    ('cpuLimit',23,'bb24','bb25','parse false false true = [.unknown]'),
    ('cpuLimit',(25,0),'1_usize','0_usize','units 100000 100000 = 1'),
    ('cpuLimit',(25,2),'1_usize','0_usize','units 100001 100000 = 2'),
    ('minimum',1,'true','false','modes = [true,false]'),
    ('maximumMode',1,'false','true','modes = [true,false]'),
    ('threads',14,'bb15','bb16','consume true = [.unknown]'),
    ('threads',19,'bb20','bb21','field true false = [.unknown]'),
    ('threads',22,'bb24','bb23','field false false = [.next]'),
    ('threads',35,'bb39','bb36','separator false false true = [.unknown]'),
    ('threads',37,'bb40','bb38','separator false true true = [.advance,.next]'),
    ('nproc',46,'bb47','bb55','run false true false false = [.get,.availableError,.diag,.fail]'),
    ('nproc',47,'bb48','bb49','run true true false false = [.get,.installedError,.diag,.fail]'),
    ('nproc',(54,0),'1_i32','0_i32','codes = [1,1,0]'),
    ('nproc',55,'bb65','bb56','run true false true false = [.get,.sub,.format,.send,.success]'),
    ('nproc',55,'bb56','bb65','run false false true false = [.get,.minimum,.maximum,.raise,.cap,.sub,.format,.send,.success]'),
    ('nproc',62,'_76','_66','bounded 2 1 4 = 2'),
    ('nproc',62,'::max','::min','bounded 2 1 4 = 2'),
    ('nproc',63,'::min','::max','bounded 2 7 3 = 3'),
    ('nproc',65,'bb66','bb67','run true false true false = [.get,.sub,.format,.send,.success]'),
    ('nproc',(67,0),'1_u64','0_u64','floor = 1'),
    ('nproc',74,'bb75','bb76','run true false false true = [.get,.floor,.format,.send,.fail]'))
