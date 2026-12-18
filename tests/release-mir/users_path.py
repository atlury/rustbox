"""Session listing from deployed users MIR and the record visitor closures."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    take = c['selectSession']
    require(take[0][0],'_3 = copy (_2.6: &[u8]);')
    require('::user_session(move _5)' in take[0][-1],True)
    for pc,op in ((2,'::iter(copy _3)'),(3,'::rposition::'),(4,'const 0_usize'),
                  (5,'::index(move _3, move _13)'),(6,'::to_vec(move _12)'),(7,'::push(move _14, move _11)')):
        require(op in take[pc][-1],True)
    gate = c['filterSession']
    require('::session_exists(move _7)' in gate[5][-1],True)
    require('::call_mut(' in gate[13][-1],True)
    collect = project(take,{1:'active'},{3:'trim',7:'save'})
    probe = c['session']
    require('kill(move _1, const 0_i32)' in probe[2][-1],True)
    require(re.findall(r'(\d+): bb',probe[6][-1]),['3','1'])
    def result(tag):
        return project(probe,{6:tag},{4:'found',8:'found',9:'absent',13:'error'},6)
    reply = f'(if err == 3 then {result(3)} else if err == 1 then {result(1)} else {result(5)})'
    pad, = re.findall(r'Ne\(copy _3, const (\d+)_u8\)',c['nonSpace'][0][1])
    step, = re.findall(r'Add\(copy _2, const (\d+)_usize\)',c['endIndex'][0][0])

    # Follow the visitor's error back through the record reader. The
    # two record layouts have different offsets before the callback.
    callback, = [i for i,b in enumerate(c['records']) if '::call_mut(' in b[-1]]
    require('_0 = records::<' in c['visit'][4][-1],True)
    def propagate(name,pc):
        code = c[name]
        require('::from_residual(' in code[pc+2][-1],True)
        return project(code,{pc:'failed'},{pc+2:'error'},pc,{pc+1:'[.next]'})
    for name,pc,flag in [('who',97,'_170'),('uptime',48,'_163')]:
        require('visit::<' in c[name][pc][-1] and ', move '+flag+', move' in c[name][pc][-1],True)

    p = c['users']
    require(p[14][0],'_19 = PtrMetadata(copy _17);')
    require(p[17][-2],'_66 = const false;')
    require(p[18][:2],['_21 = const login::UTMP;','_66 = const true;'])
    require('login_records(move _21, copy _66)' in p[20][-1],True)
    require('(move _33, move _66, move _34)' in p[27][-1],True)
    for pc,op in ((27,'visit::<'),(35,'::sort_unstable('),(41,'::next('),
                  (45,'write_fd(const 1_i32, move _54)'),(54,'write_fd(const 1_i32, move _59)')):
        require(op in p[pc][-1],True)
    for pc in (24,31,49,58):
        require('_0 = ' in p[pc][-1] and '::from_residual(' in p[pc][-1],True)
    require(p[48][0],'_61 = Add(copy _50, const 1_usize);')
    require(p[51][0],'_60 = Eq(move _61, move _62);')
    require('const b"\\n"' in p[52][0] and 'const b" "' in p[53][0],True)
    require(p[57][-1],'goto -> bb41;')
    return dict(pad=pad,step=step,
        visit=project(c['visit'],{2:'failed'},{4:'visit',5:'error'},2),
        records=propagate('records',callback+2),
        who=propagate('who',99),uptime=propagate('uptime',50),
        probe=project(probe,{0:0,3:('success',0,1)},{4:'found'},0,{6:reply}),
        choose=project(gate,{0:'live',2:'active',3:'nonpositive',7:'failed',9:'existsNow'},
                       {5:'probe',10:'error'},0,{13:collect}),
        source=project(p,{14:('zero',0,1),16:('one',1,2)},{17:'file',18:'live'},14,
                       {15:'[.error]',20:'[.openDb]'}),
        scan=project(p,{22:('opened',0,1),26:'present',29:('complete',0,1)},
                     {27:'visit',35:'sort'},22,{24:'[.error]',31:'[.error]',41:'[.iterate]'}),
        send=project(p,{42:'more',47:('sent',0,1),51:'last',56:('ended',0,1)},
                     {45:'name',52:'newline',53:'space',54:'separator'},41,
                     {44:'[.done]',49:'[.error]',58:'[.error]',57:'[.iterate]'}))


def validate(arch,files,out):
    inputs = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn users(' in p.read_text()]
    names = {'users','records','who','uptime'}
    code,hits = group(inputs,arch,'ConsoleTools',len(names),__name__,names.__contains__)
    more,closures = group(inputs,None,'UsersPath',5,__name__)
    system,probes = group(files,arch,'Platform',1,__name__,lambda n:n=='session')
    hits.update(probes)
    code.update(system)
    hits.update(closures)
    pc = 44 if arch=='aarch64' else 46
    flip = ('records',pc,f'bb{pc+2}',f'bb{pc+1}','recordResult true = [.error]')
    verify(arch,out,'UsersPath',code|more,hits,extract,'nonSpace',(*changes,flip))
    return hits


changes = (
    ('nonSpace',(0,1),'32_u8','9_u8','keep 32 = false'),
    ('endIndex',(0,0),'1_usize','0_usize','endPos 31 = 32'),
    ('selectSession',1,'bb9','bb2','choose false false true true = []'),
    ('filterSession',0,'bb13','bb1','choose true false false false = [.trim,.save]'),
    ('filterSession',3,'bb13','bb5','choose true true true false = [.trim,.save]'),
    ('filterSession',9,'bb15','bb12','choose true true false false = [.probe]'),
    ('filterSession',9,'bb12','bb15','choose true true false true = [.probe,.trim,.save]'),
    ('filterSession',7,'bb10','bb9','gate true true false true true = [.probe,.error]'),
    ('visit',2,'bb5','bb4','start true = [.error]'),
    ('who',99,'bb101','bb100','whoResult true = [.error]'),
    ('uptime',50,'bb52','bb51','uptimeResult true = [.error]'),
    ('session',6,'bb7','bb8','probe false 5 = [.error]'),
    ('session',6,'bb8','bb7','probe false 1 = [.found]'),
    ('session',6,'bb9','bb8','probe false 3 = [.absent]'),
    ('session',3,'bb4','bb5','probe true 5 = [.found]'),
    ('users',14,'bb18','bb17','source true false = [.live,.openDb]'),
    ('users',16,'bb17','bb15','source false true = [.file,.openDb]'),
    ('users',16,'bb15','bb17','source false false = [.error]'),
    ('users',22,'bb24','bb23','scan false true true = [.error]'),
    ('users',26,'bb27','bb34','scan true true true = [.visit,.sort,.iterate]'),
    ('users',26,'bb34','bb27','scan true false true = [.sort,.iterate]'),
    ('users',29,'bb31','bb30','scan true true false = [.visit,.error]'),
    ('users',42,'bb44','bb43','send false true true true = [.done]'),
    ('users',47,'bb49','bb48','send true false false true = [.name,.error]'),
    ('users',51,'bb53','bb52','send true true false true = [.name,.space,.separator,.iterate]'),
    ('users',51,'bb52','bb53','send true true true true = [.name,.newline,.separator,.iterate]'),
    ('users',56,'bb58','bb57','send true true true false = [.name,.newline,.separator,.error]'),
    ('users',56,'bb57','bb58','send true true false true = [.name,.space,.separator,.iterate]'))
