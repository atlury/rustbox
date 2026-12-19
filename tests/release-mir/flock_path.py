"""Project named lock acquisition, descriptor identity and timed retry edges."""
import re
from compose import require
from launch_path import group, project, verify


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
    return dict(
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
                       {148:'[.conflict]',169:'[.ready]',173:'[.exec]',175:'[.fork]',179:'[]'}),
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
    c['arm'] = arch=='aarch64'
    ready = 'inspect false false true false = [.pin,.stat,.proc,.reopen,.drop,.ready]'
    verify(arch,out,'FlockPath',c,hits,extract,'lockOpen',(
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
