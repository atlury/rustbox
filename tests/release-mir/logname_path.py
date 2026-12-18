"""Compiled selection and output decisions for logname."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    match = c['session']
    tag, = re.findall(r'switchInt\(copy _2\) -> \[(\d+): bb1, otherwise: bb2\]',match[0][-1])
    require(match[0][0],'_2 = copy ((*_1).0: i16);')
    require(match[1][0],'_5 = no_retag copy ((*_1).6: &[u8]);')
    require('::trim_ascii_end(move _5)' in match[1][-1],True)
    require(match[2][0],'_0 = const false;')
    source, = re.findall(r'::is_empty\(move (_[45])\)',match[3][-1])
    require(match[4][0],'_0 = Not(move _3);')
    select = c['loginArg']
    require(select[0][:3],['_4 = copy (_2.5: &[u8]);','_5 = copy (_2.6: &[u8]);','_3 = copy _4;'])
    for pc,fragment in [(0,'::user_session('),(2,'::eq(move _14, move _9)'),
                        (4,'::is_none('),(6,'::to_vec(move _5)')]:
        require(fragment in select[pc][-1],True)
    require('::Some(move _13)' in select[7][0],True)
    require(select[8][1],'(*_17) = move _12;')
    p = c['logname']
    for pc,call in [(0,'options(move _1, move _5, const false, move _6)'),(4,'::info('),
                    (13,'::is_empty(move _18)'),(15,'::input_terminal()'),(18,'login_inputs(const login::UTMP)'),
                    (21,'login_uid(move _99)'),(29,'login_file(move _39)'),(32,'::open(move _42)'),
                    (41,'::next(move _49, const 10_u8'),(48,'lookup_uid_in_passwd(move _55, copy _33)'),
                    (63,'const b"/dev/"'),(65,'login_file(move _76)'),(68,'visit::<')]:
        require(call in p[pc][-1],True)
    for pc in (50,53,77,80):
        require('write_fd(const 1_i32,' in p[pc][-1],True)
    for pc in (53,80):
        require(r'const b"\n"' in p[pc][0] and p[pc][-1].startswith('_0 = '),True)
    for pc in (5,10,22,27,33,38,45,54,69,74,81):
        require('::from_residual(' in p[pc][-1],True)
    require(p[57],['goto -> bb41;'])
    inputs = c['sources']
    require('_14 = [move _15, move _17, move _19];' in inputs[10],True)
    require('::push(move _30, move _28)' in inputs[17][-1] and 'for_streams(move _33,' in inputs[22][-1],True)
    uid = c['audit']
    require('read_limited(move _18, const 32_usize)' in uid[11][-1],True)
    require('parse_loginuid(' in uid[25][-1] and '::ok_or_else' in uid[27][-1],True)
    # project starts at the first switch for each step and stops before back edges.
    return dict(
        tag=tag,field='name.reverse.dropWhile padding' if source=='_4' else 'name',
        pick=project(select,{1:'active',3:'same',5:'vacant'},{6:'copyName',8:'save'}),
        entry=project(p,{2:'bad',8:'failed',9:'printed',14:'empty'},{0:'options',4:'info'},0,
                      {5:'[.failure]',10:'[.failure]',12:'[.done]',15:'[.terminal]',16:'[.failure]'}),
        descriptor=project(inputs,{13:'more',16:'pinned'},{17:'includeFd'},13,{12:'[.next]',22:'[.confine]'}),
        setup=project(inputs,{2:'bad',13:0,24:'denied'},{0:'pin',4:'inputs',22:'confine'},0,
                      {5:'[.failure]',25:'[.ready]',26:'[.failure]'}),
        fileOK=project(c['regular'],{2:'bad',7:'nonregular'},{},0,{5:'false',8:'false',10:'true'}),
        auditID=project(uid,{0:'present',4:'bad',10:'denied',16:'failed',22:'unset'},
                        {2:'check',6:'openFile',11:'read'},0,
                        {1:'[.fallback]',7:'[.failure]',12:'[.failure]',18:'[.failure]',23:'[.fallback]',25:'[.parse]'}),
        source=project(p,{20:'failed',25:'bad'},{},18,{22:'[.failure]',26:'[.ready]',27:'[.failure]'}),
        accountFile=project(p,{31:'failed',36:'denied'},{29:'check',32:'openFile'},29,
                            {33:'[.failure]',38:'[.failure]',37:'[.ready]'}),
        accountRow=project(p,{43:'failed',44:'more',49:'matched',52:('sent',0,1)},{50:'writeName'},41,
                           {45:'[.failure]',58:'[.missing]',57:'[.next]',53:'[.newline]',54:'[.failure]'}),
        lookup=project(p,{26:'uid',61:('tty',0,1),64:'devPath',67:('regular',0,1),72:('complete',0,1),
                          73:'found',79:('sent',0,1)},{63:'strip',68:'scan',77:'writeName'},26,
                       {29:'[.account]',117:'[.missing]',85:'[.missing]',69:'[.failure]',74:'[.failure]',
                        84:'[.missing]',80:'[.newline]',81:'[.failure]'}))


def validate(arch,files,out):
    targets = {'session','loginArg','logname'}
    inputs = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn logname(' in p.read_text()]
    code,_ = group(inputs,None,'ConsoleTools',len(targets),__name__,targets.__contains__)
    system, = [p for p in files if p.name.startswith('rustbox_sys-')]
    extra,hits = group([*inputs,system],None,'LognameSources',3,__name__)
    verify(arch,out,'LognamePath',dict(code,**extra),hits,extract,'options',changes)
    return hits


changes = (
    ('logname',2,'1: bb5','1: bb4','entry true false false true = [.options,.failure]'),
    ('logname',8,'1: bb10','1: bb9','entry false true true true = [.options,.info,.failure]'),
    ('logname',9,'bb12','bb13','entry false false true true = [.options,.info,.done]'),
    ('logname',14,'bb16','bb15','entry false false false false = [.options,.info,.failure]'),
    ('logname',14,'bb15','bb16','entry false false false true = [.options,.info,.terminal]'),
    ('sources',13,'1: bb14','1: bb15','descriptor true false = [.next]'),
    ('sources',16,'1: bb17','1: bb19','descriptor true true = [.includeFd,.next]'),
    ('sources',16,'0: bb19','0: bb17','descriptor true false = [.next]'),
    ('session',0,'7: bb1','8: bb1','activeUser 7 [97] = true'),
    ('session',3,'move _4','move _5','activeUser 7 [32,9] = false'),
    ('loginArg',1,'bb11','bb2','pick false true true = []'),
    ('loginArg',3,'bb10','bb4','pick true false true = []'),
    ('loginArg',5,'bb9','bb6','pick true true false = []'),
    ('loginArg',5,'bb6','bb9','pick true true true = [.copyName,.save]'),
    ('sources',2,'1: bb5','1: bb4','setup true false = [.pin,.failure]'),
    ('sources',24,'1: bb26','1: bb25','setup false true = [.pin,.inputs,.confine,.failure]'),
    ('regular',2,'1: bb5','1: bb4','fileOK true false = false'),
    ('regular',7,'bb8','bb10','fileOK false true = false'),
    ('audit',0,'0: bb1','0: bb2','auditID false false false false false = [.fallback]'),
    ('audit',4,'1: bb7','1: bb6','auditID true true false false false = [.check,.failure]'),
    ('audit',10,'1: bb12','1: bb11','auditID true false true false false = [.check,.openFile,.failure]'),
    ('audit',16,'1: bb18','1: bb23','auditID true false false true false = [.check,.openFile,.read,.failure]'),
    ('audit',22,'bb23','bb24','auditID true false false false true = [.check,.openFile,.read,.fallback]'),
    ('logname',20,'1: bb22','1: bb21','source true false = [.failure]'),
    ('logname',25,'1: bb27','1: bb26','source false true = [.failure]'),
    ('logname',31,'1: bb33','1: bb32','accountFile true false = [.check,.failure]'),
    ('logname',36,'1: bb38','1: bb37','accountFile false true = [.check,.openFile,.failure]'),
    ('logname',43,'1: bb45','1: bb44','accountRow true false false false = [.failure]'),
    ('logname',44,'bb58','bb47','accountRow false false false false = [.missing]'),
    ('logname',49,'0: bb57','0: bb50','accountRow false true false true = [.next]'),
    ('logname',52,'1: bb54','1: bb53','accountRow false true true false = [.writeName,.failure]'),
    ('logname',26,'bb29','bb61','lookup true true true true true true true = [.account]'),
    ('logname',61,'bb117','bb62','lookup false false true true true true true = [.missing]'),
    ('logname',64,'bb85','bb65','lookup false true false true true true true = [.strip,.missing]'),
    ('logname',67,'bb69','bb68','lookup false true true false true true true = [.strip,.failure]'),
    ('logname',72,'bb74','bb73','lookup false true true true false true true = [.strip,.scan,.failure]'),
    ('logname',73,'bb84','bb76','lookup false true true true true false true = [.strip,.scan,.missing]'),
    ('logname',79,'bb81','bb80','lookup false true true true true true false = [.strip,.scan,.writeName,.failure]'),
    ('logname',79,'bb80','bb81','lookup false true true true true true true = [.strip,.scan,.writeName,.newline]'))
