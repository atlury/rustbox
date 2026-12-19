"""Project named lock acquisition, descriptor identity and timed retry edges."""
import re
from compose import require
from launch_path import group, project, verify
from values import bodies, instructions


def returned(run):
    # A successful direct exec never returns here. The result handler
    # can write to stderr, so observe the drop before entering it.
    events = {173:'exec',175:'fork'}
    stops = {}
    for pc,block in enumerate(run[170:],170):
        if 'core::mem::drop::<Lock>' in block[-1]:
            if block[0]=='_158 = move _100;' and '(move _158)' in block[-1]:
                events[pc] = 'release'
        if '::unwrap_or_else::' in block[-1] and '(move _149,' in block[-1]:
            stops[pc] = '[.resolve]'
    return project(run,{171:'direct'},events,170,stops)


def extract(c):
    op,run,wait = (c[n] for n in ('lockOpen','flock','acquire'))
    def bits(line):
        value, = re.findall(r'const (\d+)_i32',line)
        return value
    def tags(line,target):
        return '['+','.join(re.findall(r'(\d+): bb'+str(target)+r'\b',line))+']'
    require('Lock::open(move _24, move _105, move _109)' in run[132][-1],True)
    require('Lock::acquire(' in run[136][-1] and 'Lock::inherited(' in run[124][-1],True)
    require('open64(move _15, move _12, const 438_u32)' in op[14][-1],True)
    require('pin_file(move _1)' in op[19][-1] and 'stat_raw(move _30)' in op[22][-1],True)
    require('fstat(move _1, move _4)' in c['statRaw'][2][-1],True)
    require('proc_fd_cstr(move _34)' in op[31][-1] and 'open64(move _36, move _38)' in op[33][-1],True)
    require('fd_num_cstr(move _1)' in c['procFd'][2][-1],True)
    mode = '_48' if c['arm'] else '_49'
    require(op[27][-2],f'_27 = BitAnd(copy {mode}, const 61440_u32);')
    require('(_28 as Continue).0: libc::stat).'+('2' if c['arm'] else '3')+': u32)' in
            op[27][2 if c['arm'] else 3],True)
    require('::saturating_sub(move _39, move _42)' in wait[50][-1],True)
    require('::min(move _55, copy _41)' in wait[54][-1] and 'nanosleep(' in wait[57][-1],True)
    require('::ge(move _68, move _75)' in wait[76][-1],True)
    require('Lock::attempt(' in wait[18][-1] and 'LockOutcome::Acquired(move _24)' in wait[30][0],True)
    require('::ok(move _19)' in wait[14][-1] and '::saturating_sub(move _29, move _26)' in wait[26][-1],True)
    require('elapsed time unavailable' in run[150][-1] and '::write_fd(' in run[160][-1],True)
    require(run[133][-1].startswith('_100 = ') and run[136][0]=='_123 = &_100;',True)
    require('Fd(move _35)' in op[40][1] and '_owner: move _44' in op[40][3],True)
    require('::execvp(' in run[173][-1] and '::run_command(' in run[175][-1],True)
    require('drop(_100)' in run[182][-1],True)
    spawn,child = c['spawn'],c['runAs']
    require('::run_as(move _1, move _3, move _2)' in c['runCommand'][5][-1],True)
    require('timeout::wait(move _1, move _2)' in c['reap'][0][-1],True)
    require('waitpid(copy _1, move _5, copy _2)' in c['wait'][1][-1],True)
    require('WEXITSTATUS(move _19)' in child[18][-1] and 'WTERMSIG(move _19)' in child[19][-1],True)
    require('::spawn(' in child[0][-1] and 'reap(move _9, const 0_i32)' in child[4][-1],True)
    require('pipe()' in spawn[5][-1] and 'fork_child()' in spawn[10][-1],True)
    require('_46 = move _16;' in spawn[27] and 'drop::<Fd>(move _46)' in spawn[27][-1],True)
    require('::read_fd(' in spawn[29][-1] and 'reap(move _21, const 0_i32)' in spawn[42][-1],True)
    # Capture passes its own pipe reader by reference. Follow that field
    # through the parent arm, including the take and the actual drop.
    cap = c['capture']
    require('_20 = &mut _6;' in cap[10] and 'reader: copy _20' in cap[10][2],True)
    require('_6 = move _11;' in cap[9] and 'move _12, move _18)' in cap[10][-1],True)
    require('move _17)' in cap[11][-1] and '_27 = move _6;' in cap[19],True)
    require('(_1.1: &mut core::option::Option<Fd>)' in c['pack'][0][2] and
            c['pack'][0][3]=='_0 = (copy _2, move _3, copy _5);',True)
    require(').2: &mut core::option::Option<Fd>' in spawn[25][2] and
            'drop::<Fd>(move _42)' in spawn[25][-1] and 'Some(copy _43)' in spawn[26][0],True)
    require('(_40 as Some)' in spawn[39][0] and 'take(move _56)' in spawn[39][-1],True)
    require('drop::<Option<Fd>>(move _58)' in spawn[40][-1],True)
    capture = {25:'closeOutput',27:'closeWrite',29:'readReply',40:'closeReader',42:'reap'}
    return dict(
        returned=returned(run),
        cleanup=project(run,{162:'failed'},{164:'fail',182:'release'},162,{167:'[.ready]',183:'[]'}),
        launch=project(spawn,{9:'pipeErr',13:'forkErr',16:1,18:0,30:0,32:('error',4,0),37:0},
                       {5:'pipe',10:'fork',27:'closeWrite',29:'readReply',42:'reap'},5,
                       {11:'[.fail]',15:'[.fail]',35:'[.ready]',43:'[.fail]'}),
        reply=project(spawn,{30:1,33:('intr',4,5),37:0},{29:'readReply',42:'reap'},29,
                      {38:'[.retry]',43:'[.fail]'}),
        captured=project(spawn,{18:1,30:('ok',0,1),32:('eof',0,4),33:('intr',4,5),37:1},
                         capture,18,{35:'[.ready]',38:'[.retry]',43:'[.fail]'}),
        shortReply=project(spawn,{30:0,32:1,37:1},capture,29,{43:'[.fail]',35:'[.ready]',38:'[.retry]'}),
        collect=project(c['wait'],{2:'ok',6:('intr',4,5)},{1:'reap',4:'status',8:'fail'},1,{9:'[.retry]'}),
        child=project(child,{2:'launchErr',8:'waitErr',13:'missing',17:'exited'},
                      {0:'launch',4:'reap',5:'fail',10:'fail',15:'fail',18:'status',19:'signal'}),
        base=bits(child[20][0]),
        route=project(run,{122:'empty'},{124:'inherited',132:'named'},122,{136:'[.lock]'}),
        access=project(op,{5:'writable',10:'close'},{8:'write',9:'read',11:'closeExec'},5,{12:'[]'}),
        masks='['+','.join(bits(op[pc][0]) for pc in (8,9,11))+']',
        create=bits(op[12][1])+' ||| '+bits(op[12][2]),pin=bits(c['pinFile'][9][-1]),
        reopen=bits(op[33][0]),same=str(op[22][2]=='_30 = copy (_21.0: i32);' and
                                      op[31][0]=='_34 = copy (_21.0: i32);').lower(),
        existing=tags(op[17][-1],19),allowed=tags(op[27][-1],31),
        choose=project(op,{15:'failed',17:('present',17,5)},{14:'create',18:'fail'},14,
                       {19:'[.pin]',40:'[.ready]'}),
        inspect=project(op,{21:'pinErr',26:'statErr',27:('regular',32768,4096),34:'openErr'},
                        {19:'pin',22:'stat',30:'reject',31:'proc',33:'reopen',37:'drop',42:'drop',
                         23:'fail',28:'fail',36:'fail'},19,{40:'[.ready]'}),
        begin=project(wait,{0:'specified',1:'verbose',3:'zero',7:'fault'},
                      {5:'clock',10:'fail',12:'clock'},0,{18:'[.attempt]'}),
        commit=project(wait,{19:0,22:'verbose',23:'started',25:'fault'},
                       {18:'attempt',24:'clock',27:'measured',29:'unknown',30:'committed'},18,{20:'[.fail]'}),
        report=project(run,{146:1,147:'verbose',149:'measured',162:'failed',168:'empty',171:'direct'},
                       {150:'unknown',151:'measured',160:'output',164:'fail'},146,
                       {148:'[.conflict]',169:'[.ready]',173:'[.exec]',175:'[.fork]',180:'[]'}),
        busy=project(wait,{40:0,42:'timed',46:'fault'},{43:'conflict',44:'clock',48:'fail'},
                     40,{50:'[.check]'}),
        retry=project(wait,{52:'zero',58:('ok',0,1),60:('intr',4,5),69:1,72:'clockErr',77:'expired'},
                      {53:'conflict',57:'pause',62:'fail',70:'clock',74:'fail',78:'conflict'},
                      50,{17:'[.retry]'}))


def validate(arch,files,out):
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn flock(' in p.read_text()]
    c,hits = group([sys],arch,'SystemCalls',2,__name__,{'lockOpen','acquire'}.__contains__)
    for path,title,keys in [(sys,'Platform',{'pinFile','statRaw','procFd'}),(port,'SystemTools',{'flock'})]:
        extra,_ = group([path],arch,title,len(keys),__name__,keys.__contains__)
        c.update(extra)
    extra,_ = group([sys],arch,'SystemCalls',3,__name__,{'spawn','wait','capture'}.__contains__)
    c.update(extra)
    for _,sig,body in bodies(sys.read_text()):
        if sig.startswith('fn reap('):
            c['reap'] = instructions(body)
        if sig.startswith('fn timeout::<impl '):
            for key,method in [('runCommand','::run_command('),('runAs','::run_as('),('pack','::capture::{closure#0}(')]:
                if method in sig:
                    require(key in c,False)
                    c[key] = instructions(body)
    c['arm'] = arch=='aarch64'
    ready = 'inspect false false true false = [.pin,.stat,.proc,.reopen,.drop,.ready]'
    verify(arch,out,'FlockPath',c,hits,extract,'lockOpen',(
        ('flock',171,'bb175','bb172','returned false = [.fork,.release,.resolve]'),
        ('flock',174,'bb177','bb178','returned true = [.exec,.release,.resolve]'),
        ('flock',176,'bb177','bb178','returned false = [.fork,.release,.resolve]'),
        ('flock',(177,0),'_100','_101','returned true = [.exec,.release,.resolve]'),
        ('flock',165,'bb180','bb183','cleanup true = [.fail,.release]'),
        ('spawn',9,'bb11','bb10','launch true false false = [.pipe,.fail]'),
        ('spawn',13,'bb14','bb16','launch false true false = [.pipe,.fork,.fail]'),
        ('spawn',32,'bb34','bb35','launch false false true = [.pipe,.fork,.closeWrite,.readReply,.reap,.fail]'),
        ('runAs',2,'bb4','bb5','child false false false true = [.launch,.reap,.status]'),
        ('runAs',8,'bb10','bb9','child false true false true = [.launch,.reap,.fail]'),
        ('spawn',33,'bb38','bb31','reply true = [.readReply,.retry]'),
        ('spawn',31,'bb37','bb38','reply false = [.readReply,.reap,.fail]'),
        ('spawn',37,'1: bb39','1: bb42','captured false false false = [.closeOutput,.closeWrite,.readReply,.closeReader,.reap,.fail]'),
        ('spawn',39,'bb40','bb41','captured true false false = [.closeOutput,.closeWrite,.readReply,.closeReader,.reap,.fail]'),
        ('spawn',32,'bb31','bb35','shortReply = [.readReply,.closeReader,.reap,.fail]'),
        ('spawn',32,'bb35','bb34','captured true true false = [.closeOutput,.closeWrite,.readReply,.ready]'),
        ('spawn',33,'bb38','bb31','captured false false true = [.closeOutput,.closeWrite,.readReply,.retry]'),
        ('wait',6,'bb9','bb7','collect false true = [.reap,.retry]'),
        ('wait',6,'bb7','bb9','collect false false = [.reap,.fail]'),
        ('runAs',17,'bb19','bb18','child false false false false = [.launch,.reap,.signal]'),
        ('runAs',(20,0),'128_i32','0_i32','signalBase = 128'),
        ('flock',122,'bb126','bb123','route false = [.named,.lock]'),
        ('lockOpen',5,'bb8','bb9','access true false = [.write]'),
        ('lockOpen',10,'bb11','bb12','access false true = [.read,.closeExec]'),
        ('lockOpen',(11,0),'524288','0','masks = [2,0,524288]'),
        ('lockOpen',(12,2),'128_i32','0_i32','creation = 192'),
        ('lockOpen',15,'bb39','bb16','choose false false = [.create,.ready]'),
        ('lockOpen',17,'17: bb19','17: bb18','choose true true = [.create,.pin]'),
        ('pinFile',9,'2621440','524288','pinFlags = 2621440'),
        ('lockOpen',21,'bb23','bb22','inspect true false true false = [.pin,.fail]'),
        ('lockOpen',26,'bb28','bb27','inspect false true true false = [.pin,.stat,.fail,.drop]'),
        ('lockOpen',27,'16384','4096','accepted = [32768,16384]'),
        ('lockOpen',27,'bb30','bb31','inspect false false false false = [.pin,.stat,.reject,.drop]'),
        ('lockOpen',(31,0),'_21.0','_22.0','samePin'),
        ('lockOpen',(33,0),'2048_i32','0_i32','reopenFlags = 2048'),
        ('lockOpen',34,'bb37','bb35',ready),
        ('lockOpen',34,'bb35','bb37','inspect false false true true = [.pin,.stat,.proc,.reopen,.fail,.drop]'),
        ('acquire',1,'bb13','bb12','begin false false false true = [.attempt]'),
        ('acquire',7,'bb10','bb9','begin true false true true = [.clock,.fail]'),
        ('acquire',19,'bb22','bb20','commit false false false = [.attempt,.unknown,.committed]'),
        ('acquire',23,'bb29','bb24','commit true false true = [.attempt,.unknown,.committed]'),
        ('acquire',25,'bb28','bb10','commit true true true = [.attempt,.clock,.unknown,.committed]'),
        ('acquire',25,'bb26','bb28','commit true true false = [.attempt,.clock,.measured,.committed]'),
        ('flock',149,'bb150','bb151','report true false false false true = [.unknown,.output,.exec]'),
        ('flock',162,'bb163','bb164','report true false false false false = [.unknown,.output,.fork]'),
        ('flock',162,'bb164','bb163','report true false true true false = [.unknown,.output,.fail]'),
        ('acquire',42,'bb43','bb44','busy false true = [.conflict]'),
        ('acquire',46,'bb48','bb47','busy true true = [.clock,.fail]'),
        ('acquire',52,'bb53','bb54','retry true true false false false = [.conflict]'),
        ('acquire',60,'bb61','bb63','retry false false false false false = [.pause,.fail]'),
        ('acquire',77,'bb78','bb79','retry false false true false true = [.pause,.clock,.conflict]')))
    return hits
