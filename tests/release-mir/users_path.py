"""Session listing from deployed users MIR and the record visitor closures."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    take = c['selectSession']
    require(take[0][:2],['_3 = copy (_2.6: &[u8]);','_4 = copy (_2.4: i32);'])
    require('::user_session(move _6)' in take[0][-1],True)
    require(take[2][0],'_18 = no_retag copy ((*_1).0: &bool);')
    require(take[3][0],'_8 = Le(copy _4, const 0_i32);')
    require('::session_exists(move _4)' in take[4][-1],True)
    for pc,op in ((6,'::iter(copy _3)'),(7,'::rposition::'),(8,'const 0_usize'),
                  (9,'::index(move _3, move _17)'),(10,'::to_vec(move _16)'),(11,'::push(move _19, move _15)')):
        require(op in take[pc][-1],True)
    pad, = re.findall(r'Ne\(copy _3, const (\d+)_u8\)',c['nonSpace'][0][1])
    step, = re.findall(r'Add\(copy _2, const (\d+)_usize\)',c['endIndex'][0][0])

    p = c['users']
    require(p[14][0],'_20 = PtrMetadata(copy _18);')
    require(p[17][-2],'_68 = const false;')
    require(p[18][:2],['_22 = const login::UTMP;','_68 = const true;'])
    require('login_records(move _22, copy _17)' in p[20][-1],True)
    require('live: copy _36, names: copy _37' in p[27][-2],True)
    for pc,op in ((27,'visit::<'),(35,'::sort_unstable('),(41,'::next('),
                  (45,'write_fd(const 1_i32, move _56)'),(54,'write_fd(const 1_i32, move _61)')):
        require(op in p[pc][-1],True)
    for pc in (24,31,49,58):
        require('_0 = ' in p[pc][-1] and '::from_residual(' in p[pc][-1],True)
    require(p[48][0],'_63 = Add(copy _52, const 1_usize);')
    require(p[51][0],'_62 = Eq(move _63, move _64);')
    require('const b"\\n"' in p[52][0] and 'const b" "' in p[53][0],True)
    require(p[57][-1],'goto -> bb41;')
    return dict(pad=pad,step=step,
        choose=project(take,{1:'active',2:'live',3:'nonpositive',5:'existsNow'},
                       {4:'probe',7:'trim',11:'save'}),
        source=project(p,{14:('zero',0,1),16:('one',1,2)},{17:'file',18:'live'},14,
                       {15:'[.error]',20:'[.openDb]'}),
        scan=project(p,{22:('opened',0,1),26:'present',29:('complete',0,1)},
                     {27:'visit',35:'sort'},22,{24:'[.error]',31:'[.error]',41:'[.iterate]'}),
        send=project(p,{42:'more',47:('sent',0,1),51:'last',56:('ended',0,1)},
                     {45:'name',52:'newline',53:'space',54:'separator'},41,
                     {44:'[.done]',49:'[.error]',58:'[.error]',57:'[.iterate]'}))


def validate(arch,files,out):
    inputs = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn users(' in p.read_text()]
    code,hits = group(inputs,None,'ConsoleTools',1,__name__,lambda n:n=='users')
    more,closures = group(inputs,None,'UsersPath',3,__name__)
    hits.update(closures)
    verify(arch,out,'UsersPath',code|more,hits,extract,'nonSpace',changes)
    return hits


changes = (
    ('nonSpace',(0,1),'32_u8','9_u8','keep 32 = false'),
    ('endIndex',(0,0),'1_usize','0_usize','endPos 31 = 32'),
    ('selectSession',1,'bb13','bb2','choose false false true true = []'),
    ('selectSession',2,'bb6','bb3','choose true false false false = [.trim,.save]'),
    ('selectSession',3,'bb6','bb4','choose true true true false = [.trim,.save]'),
    ('selectSession',5,'bb14','bb6','choose true true false false = [.probe]'),
    ('selectSession',5,'bb6','bb14','choose true true false true = [.probe,.trim,.save]'),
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
