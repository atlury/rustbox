"""Bind link pinning, descriptor updates and syscall filter decisions to release MIR."""
import re
from compose import require
from launch_path import group, project, verify


def tail_rule(g):
    # Exact graph binding fixes load sources and the final instruction array.
    # Follow the emitted BPF jump offsets, including fallthrough to the next rule.
    def visit(i):
        if i in (9,10,11):
            return ('.allow','.deny','.nextRule')[i-9]
        if i in (0,2,4,7):
            return visit(i+1)
        cond = {1:'low',3:'high',5:'negative',6:'inRange',8:'validFlags'}[i]
        yes,no = map(int,re.findall(r'const (\d+)_u8',g[66+i][-1]))
        return f'(if {cond} then {visit(i+1+yes)} else {visit(i+1+no)})'
    return visit(0)


def extract(c):
    def flag(b):
        return 'true' if b else 'false'
    p,g = c['pin'],c['guard']
    t,o = c['times'],c['owner']
    n,ch,d = (88,54,0) if c['arch']=='aarch64' else (280,260,1)
    allowed = 'const false, const true)' in p[2][-1]
    labels = {1:'reject',2:'open' if allowed else 'other',6:'check',7:'reject',
              12:'reject',14:'reject',15:'accept'}
    # Case splits for jobs other than Copy and Move use the default arm.
    def by_job(blocks,pc,events,tests,stops):
        def branch(job):
            return project(blocks,{pc:job,**tests},events,pc,stops)
        return f'(if job == 0 then {branch(0)} else if job == 3 then {branch(3)} else {branch(1)})'
    require('61440_u32' in p[11][-2],True)
    require('pin: move _17' in p[15][1],True)
    require('empty_path()' in t[1][-1] and 'empty_path()' in o[0][-1],True)
    require('const 4352_u32' in g[74][-1],True)
    require('2147483648_u32' in g[71][-1],True)
    require('(_27.6: bool)' in c['cp'][20][0],True)
    require(c['move'][92][0],'_95 = copy _28;')
    # Track the parsed dereference mode to the source-pin call, before
    # reading the source timestamps. Move has its own no-follow branch.
    cp,mode,prep = c['cp'],c['sourceMode'],c['prepare']
    require('discriminant((_27.1: ports::copy_common::DerefMode))' in cp[186][1],True)
    require('set_copy_links(copy _12, move _154)' in cp[186][-1],True)
    require('prepare_staged(copy _12,' in cp[212][-1],True)
    require(mode[3][0],'((*_1).11: bool) = move _3;')
    require(prep[79][0],'_106 = copy ((*_1).11: bool);')
    def tag(block):
        n, = re.findall(r'const (\d+)_isize',' '.join(block))
        return n
    return dict(
        derefTag=tag(cp[186]),
        copyFlag=project(mode,{0:'requested'},{},0,{1:'job == '+tag(mode[1]),2:'false'}),
        source=project(prep,{77:'job == '+tag(prep[77])},{},77,
                       {79:'!stored' if 'Not(move _106)' in prep[79][1] else 'stored',
                        80:'false' if 'const false;' in prep[80][0] else 'true'}),
        usesFlag=flag('move _103)' in prep[82][-1]),
        pin=by_job(p,0,labels,{4:'openErr',10:'statErr',11:('kind == 40960',40960,32768)},{}),
        times=flag(f'syscall(const {n}_i64, move _7, move _8, move _9, const 4352_i32)' in t[3][-1]),
        owner=flag('fchownat(move _6, move _7, move _2, move _3, const 4352_i32)' in o[1][-1]),
        pair=flag('tv_sec: copy _3, tv_nsec: copy _4' in c['pair'][0][2]),
        reserved=flag('sort_unstable' in g[10][-1] and '3_u32' in g[11][0]
                      and '0: bb18, otherwise: bb17' in g[15][-1]
                      and '1_u32' in g[17][0] and '201: bb43' in g[42][-1]
                      and '0_u8, const 1_u8, move _50' in g[39][-1]
                      and 'const sandbox::DENY' in g[40][0]),
        syscalls=flag(f'({n}_i64, 40_u32), const ({ch}_i64, 48_u32)' in g[20][1]),
        emit=by_job(c['filter'],396+d,{398+d:'check'},{},{399+d:'[]',404+d:'[]'}),
        rule=tail_rule(g),
        copy=project(c['cp'],{20:'owner',126:'failed'},{125:'dropCaps'},20,
                     {130:'[.reject]',132:'[.proceed]'}),
        move=project(c['move'],{92:'noCopy',95:'failed'},{94:'dropCaps'},92,
                     {99:'[.reject]',101:'[.proceed]'}),
        files=project(c['forFiles'],{29:'renameOnly',32:'failed'},{30:'dropCaps'},29,
                      {34:'[.reject]',36:'[.proceed]'}))


def validate(arch,files,out):
    c,hits = group(files,arch,'LinkMetadata',6,__name__)
    c['arch'] = arch
    clients = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn mv::run(' in p.read_text()]
    for paths,title,keys in [(clients,'FileOps',{'cp'}),(clients,'Utilities',{'move'}),
                             (files,'Platform',{'filter','forFiles'}),
                             (files,'FileBindings',{'prepare'})]:
        other,_ = group(paths,arch,title,len(keys),__name__,keys.__contains__)
        c.update(other)
    d = int(arch=='x86_64')
    success = 'acquire 0 false false 40960 = [.open,.check,.accept]'
    sparse = 'reservedCheck = true'
    verify(arch,out,'LinkMetadata',c,hits,extract,'pin',(
        ('cp',(186,2),'2_isize','1_isize','sourceFollow 0 2 = false'),
        ('sourceMode',0,'bb1','bb2','sourceFollow 0 2 = false'),
        ('sourceMode',(1,1),'0_isize','3_isize','sourceFollow 0 2 = false'),
        ('prepare',(79,1),'Not(move _106)','move _106','sourceFollow 0 2 = false'),
        ('prepare',(80,0),'false','true','sourceFollow 3 0 = false'),
        ('prepare',82,'move _103','move _106','usesFlag = true'),
        ('pin',0,'0: bb2','0: bb1',success),
        ('pin',2,'const false','const true',success),
        ('pin',2,'const true','const false',success),
        ('pin',11,'bb15','bb14',success),
        ('pin',10,'1: bb12','1: bb11','acquire 3 false true 40960 = [.open,.check,.reject]'),
        ('times',3,'4352','4096','fileTime = true'),
        ('owner',1,'move _2','move _3','fileOwner = true'),
        ('owner',1,'4352','256','fileOwner = true'),
        ('pair',(0,2),'copy _4','copy _3','tupleOrder = true'),
        ('guard',(11,0),'3_u32','2_u32',sparse),
        ('guard',15,'bb17','bb18',sparse),
        ('guard',(17,0),'1_u32','2_u32',sparse),
        ('guard',39,'1_u8','0_u8',sparse),
        ('guard',(40,0),'DENY','ALLOW',sparse),
        ('guard',42,'201:','203:',sparse),
        ('guard',(20,1),'48_u32','40_u32','syscallLayout = true'),
        ('guard',67,'9_u8','7_u8','tailRule false true false true true = .nextRule'),
        ('guard',69,'6_u8','5_u8','tailRule true false false true true = .deny'),
        ('guard',71,'4_u8','3_u8','tailRule true true true true true = .deny'),
        ('guard',72,'3_u8','2_u8','tailRule true true false false true = .deny'),
        ('guard',74,'1_u8','0_u8','tailRule true true false true false = .deny'),
        ('filter',396+d,f'3: bb{398+d}',f'3: bb{397+d}','emitGuard 3 = [.check]'),
        ('cp',20,'bb124','bb132','copyCaps false false = [.dropCaps,.proceed]'),
        ('cp',126,'bb127','bb131','copyCaps false true = [.dropCaps,.reject]'),
        ('move',92,'bb93','bb101','moveCaps true false = [.dropCaps,.proceed]'),
        ('move',95,'bb96','bb100','moveCaps true true = [.dropCaps,.reject]'),
        ('forFiles',29,'bb30','bb36','fileCaps true false = [.dropCaps,.proceed]'),
        ('forFiles',32,'bb34','bb33','fileCaps true true = [.dropCaps,.reject]')))
    return hits
