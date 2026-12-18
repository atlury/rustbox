"""Compiled selection and output decisions for logname's terminal fallback."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    match = c['session']
    tag, = re.findall(r'switchInt\(copy _2\) -> \[(\d+): bb1, otherwise: bb2\]',match[0][-1])
    require(match[0][0],'_2 = copy ((*_1).0: i16);')
    require(match[1][0],'_4 = no_retag copy ((*_1).6: &[u8]);')
    require('::is_empty(move _4)' in match[1][-1],True)
    require(match[2][0],'_0 = const false;')
    require(match[3][0],'_0 = Not(move _3);')
    select = c['loginArg']
    require(select[0][:3],['_4 = copy (_2.5: &[u8]);','_5 = copy (_2.6: &[u8]);','_3 = copy _4;'])
    for pc,fragment in [(0,'::user_session('),(2,'::eq(move _14, move _9)'),
                        (4,'::is_none('),(6,'::to_vec(move _5)')]:
        require(fragment in select[pc][-1],True)
    require('::Some(move _13)' in select[7][0],True)
    require(select[8][1],'(*_17) = move _12;')
    p = c['logname']
    require('discriminant(_28)' in p[27][0],True)
    require('::input_terminal()' in p[15][-1],True)
    require('discriminant(_20)' in p[56][0],True)
    require('const b"/dev/"' in p[58][-1],True)
    require('const 2_usize' in p[60][-1],True)
    require('::None;' in p[60][1],True)
    require('visit::<' in p[61][-1],True)
    require('::branch(move _70)' in p[62][-1],True)
    require('discriminant(_68)' in p[64][0],True)
    require('move ((_68 as Some).0:' in p[67][0],True)
    require('write_fd(const 1_i32, move _82)' in p[68][-1],True)
    require('::branch(move _81)' in p[69][-1],True)
    require('const b"\\n"' in p[71][0],True)
    require('_0 = rustbox_sys::write_fd(const 1_i32, move _86)' in p[71][-1],True)
    for pc in (65,72):
        require('::from_residual(' in p[pc][-1],True)
    return dict(
        tag=tag,
        pick=project(select,{1:'active',3:'same',5:'vacant'},{6:'copyName',8:'save'}),
        lookup=project(p,{27:'uid',56:('tty',0,1),59:'devPath',63:('complete',0,1),64:'found',
                          70:('sent',0,1)},{58:'strip',61:'scan',68:'writeName'},27,
                       {28:'[.account]',101:'[.missing]',76:'[.missing]',65:'[.failure]',
                        75:'[.missing]',71:'[.newline]',72:'[.failure]'}))


def validate(arch,files,out):
    targets = {'session','loginArg','logname'}
    inputs = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn logname(' in p.read_text()]
    code,hits = group(inputs,None,'ConsoleTools',len(targets),__name__,targets.__contains__)
    verify(arch,out,'LognamePath',code,hits,extract,'session',changes)
    return hits


changes = (
    ('session',0,'7: bb1','8: bb1','activeUser 7 false = true'),
    ('loginArg',1,'bb11','bb2','pick false true true = []'),
    ('loginArg',3,'bb10','bb4','pick true false true = []'),
    ('loginArg',5,'bb9','bb6','pick true true false = []'),
    ('loginArg',5,'bb6','bb9','pick true true true = [.copyName,.save]'),
    ('logname',27,'bb28','bb56','lookup true true true true true true = [.account]'),
    ('logname',56,'bb101','bb57','lookup false false true true true true = [.missing]'),
    ('logname',59,'bb76','bb60','lookup false true false true true true = [.strip,.missing]'),
    ('logname',63,'bb65','bb64','lookup false true true false true true = [.strip,.scan,.failure]'),
    ('logname',64,'bb75','bb67','lookup false true true true false true = [.strip,.scan,.missing]'),
    ('logname',70,'bb72','bb71','lookup false true true true true false = [.strip,.scan,.writeName,.failure]'),
    ('logname',70,'bb71','bb72','lookup false true true true true true = [.strip,.scan,.writeName,.newline]'))
