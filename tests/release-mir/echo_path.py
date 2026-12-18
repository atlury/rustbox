"""Project echo's driver, flag and escape scanners from the emitted MIR."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    r,f,e,h = c['driver'],c['echoFlag'],c['echo'],c['hexDigit']

    def number(b,pc,i=0,kind='u8'):
        value, = re.findall(r'const (\d+)_'+kind,b[pc][i])
        return value

    def switch(block):
        return {int(k):int(v) for k,v in re.findall(r'(\d+): bb(\d+)',block[-1])}

    def branches(block,action,tail):
        for tag,dest in reversed(switch(block).items()):
            tail = f'(if n = {tag} then {action(dest)} else {tail})'
        return tail

    require('POSIXLY_CORRECT' in c['posix'][0][0] and 'env_var' in c['posix'][0][-1],True)
    require('is_some' in c['posix'][1][-1],True)
    require('RangeInclusive' in c['octDigit'][0][-1],True)
    require('is_posixly_correct' in r[0][-1] and 'render_echo(move _2, move _4)' in r[25][-1],True)
    for pc in (15,22,27):
        require('emit_stdout_exit' in r[pc][-1],True)

    def flag_action(pc):
        return {'_3 = const false;':'.quiet','_4 = const true;':'.enable',
                '_4 = const false;':'.disable'}[e[pc][0]]

    def special(pc):
        if pc in (55,46,47):
            return {55:'.cancel',46:'.zero',47:'.hex'}[pc]
        return '.put '+number(e,pc,1)

    def edge(pc):
        return 'n ≤ '+number(h,pc) if 'Le(copy' in h[pc][0] else number(h,pc)+' ≤ n'

    def hex_result(pc):
        return 'some (n - '+number(h,pc)+(' + '+number(h,pc,1) if pc!=2 else '')+')'

    def octal(start):
        return project(e,{start+1:'more',start+4:'digit'},
                       {start+5:'take',start+7:'combine',start+12:'emit'},
                       start+1,{start:'[.again]',114:'[.next]'})

    require('otherwise: bb9]' in f[8][-1] and 'otherwise: bb21]' in e[17][-1],True)
    require('otherwise: bb43]' in e[41][-1],True)
    require('Lt(copy _3, const 2_usize)' in f[0][1],True)
    require(e[55][-1],'goto -> bb129;')
    require(e[129][-1],'return;')
    for start in (84,98):
        require(f'[0: bb{start+11}, otherwise: bb{start+1}]' in e[start][-1],True)
        require('::wrapping_mul' in e[start+5][-1] and '::wrapping_add' in e[start+7][-1],True)
    require(e[0][:2],['_3 = const true;','_4 = const false;'])
    require('is_echo_flag_bytes' in e[10][-1],True)
    require('is_octal_digit' in e[87][-1] and 'is_octal_digit' in e[101][-1],True)
    require('hex_val' in e[68][-1] and 'hex_val' in e[72][-1],True)
    for pc in (79,81):
        require(r'const b"\\x"' in e[pc][1],True)
    require(e[55][0],'_0 = move _26;')
    require(e[27][0],'_2 = const true;')
    require('move _47)' in e[112][-1],True)
    def nums(items):
        return '['+','.join(items)+']'
    return dict(
        driver=project(r,{1:'posix',4:'empty',8:'firstN',9:('single',1,0),12:'help',19:'version'},
                       {0:'env',13:'help',20:'version',25:'render',15:'send',22:'send',27:'send'}),
        statuses=nums(number(r,k,-1,'i32') for k in (15,22,27)),
        start=project(e,{0:'posix',3:'empty',7:'firstN'},{},0,{8:'[.scan]',131:'[.render]'}),
        flag=project(f,{0:'short',2:('dash',45,0)},{},0,{4:'[.reject]',6:'[.scan]'}),
        accepted=branches(f[8],lambda k:'true' if k==10 else 'false','false'),
        action=branches(e[17],flag_action,'.other'),
        options=project(e,{8:'more',11:'valid'},{10:'test'},8,{15:'[.scan]',25:'[.render]'}),
        interpret=project(e,{26:'enabled'},{27:'enable'},26,{30:'[.next]'}),
        field=project(e,{30:'more',32:'escapes',125:'newline'},
                      {33:'copy',126:'lf',128:'done'},30,{36:'[.scan]',120:'[.advance]'}),
        entry=project(e,{36:'more',38:('slash',92,0),39:'following'},
                      {116:'copy'},36,{41:'[.decode]',120:'[.advance]',118:'[.next]'}),
        escape=branches(e[41],special,'(if '+number(e,43)+' ≤ n ∧ n ≤ '+number(e,45)+' then .oct else .other)'),
        end=project(e,{120:'more'},{121:'space'},120,{30:'[.next]'}),
        controls=nums([number(e,121,1),number(e,126,1),number(e,42,1)]),
        hexDigit=project(h,{pc:edge(pc) for pc in (0,3,5,7,8,9)},{},0,
                         {1:'none',**{pc:hex_result(pc) for pc in (2,4,6)}}),
        hex=project(e,{47:'first',69:'good',70:'second',73:'valid'},
                    {70:'take',74:'combine',77:'emit',79:'literal',81:'literal'},47,{114:'[.next]'}),
        octZero=octal(84),octShort=octal(98),
        octLimit=nums(number(e,k,1,'i32') for k in (84,98)),
        radix=nums([number(e,74,2),number(e,89,1),number(e,103,1),number(e,91,1),number(e,105,1)]),
        steps=nums([number(f,10,0,'usize')]+[number(e,k,0,'usize') for k in (21,22,40,89,103,118,120)]))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    text = core.read_text()
    section = text.split('\nconst is_octal_digit::promoted[0]:')[1].split('\n}',1)[0]
    require('::new(const 48_u8, const 55_u8)' in section,True)
    c,hits = group([port],None,'Operands',1,__name__,{'echo'}.__contains__)
    c['driver'] = c.pop('echo')
    hits = {k:(__name__,'driver') for k in hits}
    for title,paths,names in [('CoreTools',[core],{'echo','echoFlag'}),
                              ('EchoDigits',[port,core],{'hexDigit','octDigit','posix'})]:
        code,more = group(paths,None,title,len(names),__name__,names.__contains__)
        c.update(code)
        hits.update(more)
    verify(arch,out,'EchoPath',c,hits,extract,'driver',changes)
    return hits


changes = (
    ('driver',1,'bb3','bb2','run true false false true true false = [.env,.render,.send]'),
    ('driver',9,'bb25','bb10','run false false false false true false = [.env,.render,.send]'),
    ('driver',12,'bb13','bb17','run false false false true true false = [.env,.help,.send]'),
    ('driver',19,'bb20','bb24','run false false false true false true = [.env,.version,.send]'),
    *(('driver',k,'1_i32','0_i32','statuses = [1,1,1]') for k in (15,22,27)),
    ('echo',7,'bb131','bb8','start true false false = [.render]'),
    ('echo',3,'bb4','bb5','start true true true = [.render]'),
    ('echoFlag',2,'bb5','bb3','flag false true = [.scan]'),
    ('echoFlag',0,'bb4','bb1','flag true true = [.reject]'),
    ('echoFlag',8,'101:','102:','accepted 101 = true'),
    ('echo',11,'bb23','bb12','options true false = [.test,.render]'),
    ('echo',17,'bb19','bb20','action 69 = .disable'),
    ('echo',17,'bb20','bb19','action 101 = .enable'),
    ('echo',17,'bb18','bb20','action 110 = .quiet'),
    ('echo',26,'bb27','bb28','interpret true = [.enable,.next]'),
    ('echo',32,'bb35','bb33','field true true true = [.scan]'),
    ('echo',125,'bb128','bb126','field false true false = [.done]'),
    ('echo',120,'bb121','bb123','after true = [.space,.next]'),
    ('echo',121,'32_u8','9_u8','controls = [32,10,92]'),
    ('echo',126,'10_u8','13_u8','controls = [32,10,92]'),
    ('echo',38,'bb39','bb116','entry true true true = [.decode]'),
    ('echo',39,'bb115','bb40','entry true true false = [.copy,.next]'),
    ('echo',41,'bb55','bb52','escape 99 = .cancel'),
    ('echo',41,'bb46','bb47','escape 48 = .zero'),
    ('echo',41,'bb47','bb46','escape 120 = .hex'),
    ('echo',(45,0),'55_u8','56_u8','escape 56 = .other'),
    *(('echo',pc,f'{value}_u8','0_u8',f'escape {n} = .put {value}')
      for n,pc,value in [(92,48,92),(97,57,7),(98,56,8),(101,54,27),(102,53,12),
                         (110,52,10),(114,51,13),(116,50,9),(118,49,11)]),
    ('hexDigit',(9,0),'57_u8','58_u8','digit 58 = none'),
    ('hexDigit',(7,0),'70_u8','71_u8','digit 71 = none'),
    ('hexDigit',(8,0),'102_u8','103_u8','digit 103 = none'),
    ('echo',69,'bb79','bb70','hex true false true true = [.literal,.next]'),
    ('echo',73,'bb74','bb75','hex true true true true = [.take,.combine,.emit,.next]'),
    ('echo',(74,2),'16_u8','15_u8','radix = [16,8,8,48,48]'),
    ('echo',(84,1),'3_i32','4_i32','octLimit = [3,3]'),
    ('echo',(98,1),'3_i32','2_i32','octLimit = [3,3]'),
    ('echo',88,'bb93','bb89','octZero true false = [.emit,.next]'),
    ('echo',102,'bb103','bb107','octShort true true = [.take,.combine,.again]'),
    *((name,(pc,0),'1_usize','0_usize','steps = [1,1,1,1,1,1,1,1]')
      for name,pc in [('echoFlag',10)]+[('echo',i) for i in (21,22,40,89,103,118,120)]))
