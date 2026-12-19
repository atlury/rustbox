"""Check rev's record boundaries and the two in-place reversals."""
import re
from compose import require
from values import bodies, instructions
from launch_path import group, project, verify


def extract(c):
    p = c['textArg']
    def number(pc):
        value, = re.findall(r'const (\d+)_[iu]\d+', ' '.join(p[pc]))
        return value
    def path(start,tests,labels,stops,body=p):
        return project(body,tests,labels,start,{pc:'[.'+event+']' for pc,event in stops.items()})
    def operation(row):
        op, = re.findall(r'= (Add|Sub|Ne|Eq)\(',row)
        return {'Add':'+','Sub':'-','Ne':'!=','Eq':'=='}[op]
    def flag(line):
        value, = re.findall(r'const (true|false)',line)
        return value
    return dict(
        initial=flag(c['new'][1][0]),reached=flag(c['record'][13][0]),
        gate=path(0,{1:'finished'},{0:'clear'},{2:'done',4:'again'},c['record']),
        ended=operation(c['ended'][0][1]),advance=operation(p[93][0]),
        used=operation(c['record'][28][0]),skip=operation(c['record'][30][0]),
        atEOF='!' if 'Not(' in c['record'][14][0] else '',
        args=path(0,{1:1,265:'bad',9:'failed',10:'printed',16:'denied'},
                  {2:'parse',7:'info',14:'env'},{5:'error',11:'error',13:'done',17:'locale',18:'error'}),
        delimiter=path(22,{22:'zero'},{23:'nul',24:'lf'},{25:'files'}),
        nul=number(23),lf=number(24),fd=number(104),
        pin=path(54,{54:'empty',62:'failed'},{55:'stdin',60:'pin'},{64:'error',67:'file'}),
        file=path(67,{68:'more',72:'failed',151:1},{69:'openFile'},{74:'error',77:'read',152:'done'}),
        step=path(77,{79:'failed',80:'more',83:1,85:'utf'},{77:'read'},
                  {81:'error',67:'file',86:'units',95:'whole'}),
        unit=path(88,{88:'more'},{90:'scan',92:'reverse',93:'advance'},{87:'units',96:'whole'}),
        line=path(96,{99:'ended',106:'failed'},{97:'reverse',100:'append',104:'write'},{77:'read',108:'error'}),
        frame=path(4,{4:'empty',8:'failed',10:('eof',0,1)},{6:'read',13:'remember'},
                   {11:'error',14:'endInput',17:'search'},c['record']),
        chunk=path(17,{23:'full',29:'found'},{18:'search',20:'reserve',27:'copy',30:'skip'},
                   {4:'again',25:'error',32:'line'},c['record']))


def validate(arch,files,out):
    app, = [f for f in files if f.name.startswith('rustbox_primitives-') and 'fn console_more::text(' in f.read_text()]
    c,_ = group([app],None,'ConsoleTools',2,__name__,{'textArg','record'}.__contains__)
    methods = {sig.split('(')[0].split('::')[-1]:instructions(b)
               for _,sig,b in bodies(app.read_text()) if sig.startswith('fn records::')}
    c['ended'],c['new'] = methods['terminated'],methods['new']
    require(c['new'][1][0].endswith('start: const 0_usize, end: const 0_usize, eof: const false };'),True)
    require(c['record'][1][0],'_5 = copy ((*_1).4: bool);')
    require('::Ok(const false)' in c['record'][2][0],True)
    require(c['record'][13][0],'((*_1).4: bool) = const true;')
    require(c['ended'][0][0], '_2 = copy ((*_1).3: usize);')
    require(c['ended'][0][1], '_0 = Ne(move _2, const 0_usize);')
    changes = (
        ((93,0),'Add','Sub','offset 1 2 = 3'),
        (265,'1: bb5','1: bb266','args true false false false = [.parse,.error]'),
        (9,'1: bb11','1: bb10','args false true true false = [.parse,.info,.error]'),
        (10,'0: bb14','0: bb13','args false false false true = [.parse,.info,.env,.error]'),
        (22,'0: bb24','0: bb23','delimiter false = [.lf,.files]'),
        ((23,0),'0_u8','1_u8','bytes = [0,10,1]'),
        ((24,0),'10_u8','13_u8','bytes = [0,10,1]'),
        (54,'0: bb57','0: bb55','pin false false = [.pin,.file]'),
        (62,'1: bb64','1: bb63','pin true true = [.stdin,.pin,.error]'),
        (68,'1: bb69','1: bb70','file true false = [.openFile,.read]'),
        (72,'1: bb74','1: bb73','file true true = [.openFile,.error]'),
        (79,'1: bb81','1: bb80','step true false false = [.read,.error]'),
        (80,'0: bb147','0: bb83','step false false true = [.read,.file]'),
        (85,'0: bb95','0: bb86','step false true false = [.read,.whole]'),
        (88,'0: bb94','0: bb89','unit false = [.whole]'),
        (90,'bb91','bb93','unit true = [.scan,.reverse,.advance,.units]'),
        (96,'bb97','bb98','line false false = [.reverse,.write,.read]'),
        (99,'0: bb102','0: bb100','line false false = [.reverse,.write,.read]'),
        (104,'1_i32','2_i32','bytes = [0,10,1]'),
        (106,'1: bb108','1: bb107','line true true = [.reverse,.append,.write,.error]'))
    record = (
        (1,'bb2','bb3','gate true = [.clear,.done]'),
        (1,'bb3','bb2','gate false = [.clear,.again]'),
        ((13,0),'true','false','gate reached = [.clear,.done]'),
        ((14,0),'Not(move _19)','copy _19','finalRecord false = true'),
        ((28,0),'Add','Sub','consume 2 3 false = 5'),
        ((30,0),'Add','Sub','consume 2 3 true = 6'),
        (8,'1: bb11','1: bb10','frame true true false = [.read,.error]'),
        (10,'0: bb13','0: bb15','frame true false true = [.read,.remember,.endInput]'),
        (10,'bb13','bb14','frame true false true = [.read,.remember,.endInput]'),
        (23,'1: bb25','1: bb24','chunk true false = [.search,.reserve,.error]'),
        (29,'0: bb31','0: bb30','chunk false false = [.search,.reserve,.copy,.again]'))
    verify(arch,out,'RevPath',c,{},extract,'options',
           [('textArg',*row) for row in changes]+
           [('record',*row) for row in record]+
           [('new',(1,0),'false','true','gate initial = [.clear,.again]'),
            ('ended',(0,1),'Ne','Eq','terminated 0 = false')])
