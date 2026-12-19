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
    require('Lock::acquire(' in run[135][-1] and 'Lock::inherited(' in run[124][-1],True)
    require('open64(move _15, move _12, const 438_u32)' in op[14][-1],True)
    require('pin_file(move _1)' in op[19][-1] and 'stat_raw(move _30)' in op[22][-1],True)
    require('fstat(move _1, move _4)' in c['statRaw'][2][-1],True)
    require('proc_fd_cstr(move _34)' in op[31][-1] and 'open64(move _36, move _38)' in op[33][-1],True)
    require('fd_num_cstr(move _1)' in c['procFd'][2][-1],True)
    mode = '_48' if c['arm'] else '_49'
    require(op[27][-2],f'_27 = BitAnd(copy {mode}, const 61440_u32);')
    require('(_28 as Continue).0: libc::stat).'+('2' if c['arm'] else '3')+': u32)' in
            op[27][2 if c['arm'] else 3],True)
    require('::saturating_sub(move _28, move _29)' in wait[37][-1],True)
    require('::min(move _42, copy _27)' in wait[41][-1] and 'nanosleep(' in wait[44][-1],True)
    require('::ge(move _55, move _62)' in wait[63][-1],True)
    return dict(
        route=project(run,{122:'empty'},{124:'inherited',132:'named'},122,{135:'[.lock]'}),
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
        retry=project(wait,{39:'zero',45:('ok',0,1),47:('intr',4,5),56:1,59:'clockErr',64:'expired'},
                      {40:'conflict',44:'pause',49:'fail',57:'clock',61:'fail',65:'conflict'},
                      37,{7:'[.retry]'}))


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
        ('acquire',39,'bb40','bb41','retry true true false false false = [.conflict]'),
        ('acquire',47,'bb48','bb50','retry false false false false false = [.pause,.fail]'),
        ('acquire',64,'bb65','bb66','retry false false true false true = [.pause,.clock,.conflict]')))
    return hits
