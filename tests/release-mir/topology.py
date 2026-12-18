"""Project tsort graph and stream decisions from the checked release body."""
import re
from abi import graph
from compose import require
from launch_path import group, project, verify
from values import bodies


def extract(c):
    code = c['topo']
    def path(entry,tests,events,stops):
        return project(code,tests,events,entry,{pc:f'[.{tag}]' for pc,tag in stops.items()})
    def constant(pc):
        value, = re.findall(r'const (\d+)_[iu]\w+', ' '.join(code[pc]))
        return value
    def delta(pc):
        op, = re.findall(r'= (Add|Sub)\(', ' '.join(code[pc]))
        return {'Add':'+','Sub':'-'}[op]+' '+constant(pc)
    return dict(
        args=path(0,{2:'bad',8:'failed',9:'printed',14:('empty',0,1),16:('one',1,2)},
                  {0:'parse',4:'info',17:'named',18:'stdin'},{5:'err',10:'err',12:'ok',15:'err',20:'pin'}),
        open=path(20,{22:'denied',28:'failed'},{20:'pin',26:'openFile'},{24:'err',30:'err',33:'read'}),
        read=path(33,{35:'failed',36:('eof',0,1),43:'full'},{40:'reserve',47:'append'},
                  {37:'err',45:'err',39:'tokens',48:'read'}),
        word=path(56,{56:'more',60:'second',61:'different',69:'odd'},{57:'intern',63:'push',65:'inc',67:'save'},
                  {55:'tokens',70:'err',72:'sort'}),
        seed=path(88,{88:('zero',0,1),90:'printed'},{91:'enqueue'},{84:'next'}),
        take=path(97,{97:'someNode',119:'left'},{99:'emit',101:'mark',102:'take'},{108:'visit',120:'search',121:'done'}),
        visit=path(109,{109:'more',113:('zero',0,1)},{112:'dec',114:'enqueue'},{108:'visit',96:'pop'}),
        scan=path(131,{131:('zero',0,1),134:'first',141:'edge',144:'linked'},
                  {135:'start',157:'link'},{127:'next',145:'trace'}),
        trace=path(147,{149:'last'},{148:'emit',151:'remove',153:'dec',155:'follow'},{146:'trace',168:'done'}),
        again=path(161,{161:'stuck',164:'empty'},{},{125:'search',169:'check'}),
        report=path(169,{170:'missing'},{172:'report'},{171:'err',80:'restart'}),
        write=path(188,{190:'failed'},{188:'write'},{191:'groups',192:'err'}),
        header=path(203,{206:'failed'},{203:'write'},{201:'next',208:'err'}),
        member=path(220,{223:'failed'},{220:'write'},{218:'next',225:'err'}),
        outcome=path(228,{228:'clean'},{},{229:'ok',230:'exitError'}),
        add=delta(65),pop=delta(101),dec=delta(112),cut=delta(153),
        lf=constant(185),out=constant(188),err=constant(203),diag=constant(220),rc=constant(230))


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn tsort::run(' in p.read_text()]
    c,_ = group([app],None,'OrderTools',1,__name__,lambda name:name=='topo')
    closures = {sig.split('(')[0]:graph(body) for _,sig,body in bodies(app.read_text())
                if sig.startswith('fn tsort::run::')}
    require(closures['fn tsort::run::{closure#1}'],'''switchInt(copy (*_2)) -> [32: bb2, 9: bb2, 10: bb2, otherwise: bb1];
_0 = const false; goto -> bb3;
_0 = const true; goto -> bb3;
return;''')
    require(closures['fn tsort::run::{closure#2}'],'''_4 = no_retag copy (*_2); _3 = core::slice::<impl [u8]>::is_empty(move _4) -> [return: bb1, unwind unreachable];
_0 = Not(move _3); return;''')
    require(closures['fn tsort::run::{closure#3}'],'''_6 = no_retag copy (_1.0: &mut alloc::vec::Vec<tsort::Item<'_>>); _2 = &(*_6); _0 = alloc::vec::Vec::<Item<'_>>::len(move _2) -> [return: bb1, unwind unreachable];
_7 = no_retag copy (_1.1: &[u8]); _5 = alloc::vec::Vec::<usize>::new() -> [return: bb2, unwind unreachable];
_4 = Item::<'_> { name: copy _7, count: const 0_usize, printed: const false, successors: move _5 }; _3 = alloc::vec::Vec::<Item<'_>>::push(move _6, move _4) -> [return: bb3, unwind unreachable];
return;''')
    require(closures['fn tsort::run::{closure#5}'],
            '_3 = copy (*_2); _5 = no_retag copy ((*_1).0: &usize); _4 = copy (*_5); _0 = Eq(copy _3, move _4); return;')
    changes = (
        (2,'1: bb5','1: bb4','args true false false true false = [.parse,.err]'),
        (8,'1: bb10','1: bb9','args false true true true false = [.parse,.info,.err]'),
        (16,'bb15','bb17','args false false false false false = [.parse,.info,.err]'),
        (22,'1: bb24','1: bb23','opening true false = [.pin,.err]'),
        (28,'1: bb30','1: bb29','opening false true = [.pin,.openFile,.err]'),
        (35,'1: bb37','1: bb36','reading true true false = [.err]'),
        (43,'1: bb45','1: bb44','reading false false true = [.reserve,.err]'),
        (61,'0: bb66','0: bb62','word true true false false = [.intern,.tokens]'),
        (69,'bb70','bb72','word false false false true = [.err]'),
        (88,'bb94','bb89','initial false false = [.next]'),
        (90,'bb93','bb91','initial true true = [.next]'),
        (97,'0: bb119','0: bb98','take false true = [.search]'),
        (119,'bb120','bb121','take false true = [.search]'),
        (113,'bb116','bb114','visit true false = [.dec,.visit]'),
        (113,'0: bb114','0: bb116','visit true true = [.dec,.enqueue,.visit]'),
        (131,'0: bb132','0: bb133','scan true true false false = [.next]'),
        (141,'0: bb158','0: bb142','scan false false false true = [.next]'),
        (144,'bb145','bb156','scan false false true true = [.trace]'),
        (149,'bb150','bb154','trace true = [.emit,.remove,.dec,.done]'),
        (149,'bb154','bb150','trace false = [.emit,.follow,.trace]'),
        (161,'0: bb163','0: bb162','again false false = [.search]'),
        (170,'bb171','bb172','report true = [.err]'),
        (170,'0: bb172','0: bb171','report false = [.report,.restart]'),
        ((65,0),'Add','Sub','grow 1 = 2'),
        ((101,1),'Sub','Add','remaining 2 = 1'),
        ((112,0),'Sub','Add','dropEdge 2 = 1'),
        ((153,0),'Sub','Add','cutEdge 2 = 1'),
        (185,'10_u8','0_u8','newline = 10'),
        (188,'1_i32','2_i32','fds = [1,2,2]'),
        (190,'1: bb192','1: bb191','writing true = [.write,.err]'),
        (206,'1: bb208','1: bb207','header true = [.write,.err]'),
        (223,'1: bb225','1: bb224','member true = [.write,.err]'),
        (228,'0: bb230','0: bb229','outcome false = [.exitError]'),
        (230,'1_i32','0_i32','exitCode = 1'))
    verify(arch,out,'Topology',c,{},extract,'options',[('topo',*row) for row in changes])
