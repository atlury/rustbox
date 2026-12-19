"""Recover UUID mode decisions, time arithmetic, field masks and output order."""
import re
from abi import graph
from compose import require
from dispatch import trie
from values import bodies,instructions
from launch_path import group,project,verify


def extract(c):
    p = c['randomUuid']
    code = {i:' '.join(block) for i,block in enumerate(c['namespace'])}
    aliases = trie(code,[0,10],'_1',1)
    spaces = []
    for key,pc in sorted(aliases.items()):
        number, = re.findall(r'const (\d+)_u8',code[pc])
        spaces.append(f'("{key}",{number})')
    def constants(pc):
        return re.findall(r'const (\d+)_[iu]\d+',' '.join(p[pc]))
    def route(v):
        return project(p,{102:'more',103:v,109:'random',113:v,118:'clock',119:v,126:'fits',137:'fits',138:v},
                       {105:'entropy',115:'clock',127:'seven',141:'one',142:'six',159:'node'},102,
                       {104:'[.done]',111:'[.error]',120:'[.error]',129:'[.error]',140:'[.error]',161:'[.format]'})
    # First mode is selected by byte. A second match is an error.
    choices = {i:constants(i)[0] for i in (18,20,21,22,23,24)}
    modes = [project(p,{17:int(bool(k)),19:k},{},17,choices) for k in [0,*b'rt67ms']]
    mask,shift,low,dce = constants(161)
    freq,interval = constants(134)
    ranges = []
    for pc in range(162,167):
        bounds = re.findall(r'(?:start|end): (\d+)_usize',p[pc][-1])
        if pc==162:
            bounds.insert(0,'0')
        if pc==166:
            bounds.append('16')
        lo,hi = bounds
        ranges.append(f'({lo},{hi})')
    return dict(
        entry=project(p,{2:'bad',8:'failed',9:'printed'},{0:'parse',4:'info'},
                      stops={5:'[.error]',10:'[.error]',12:'[.done]',13:'[.count]'}),
        arguments=project(p,{27:'extra',30:'empty',38:'invalid'},{31:'count'},25,
                          {34:'[.error]',40:'[.error]',42:'[.done]'}),
        named=project(p,{48:'space',54:'name',59:'hex',63:'invalid',72:('md5',3,5),78:'failed'},
                      {44:'space',49:'name',60:'hex',73:'md5',74:'sha1',75:'hash',82:'copy'},44,
                      {50:'[.error]',56:'[.error]',65:'[.error]',80:'[.error]',93:'[.confine]'}),
        prepare=project(p,{89:'unused',95:'denied'},{93:'confine'},43,
                        {91:'[.error]',97:'[.error]',99:'[.beginRows]'}),
        routes='\n'.join(f'  | {v} => {route(v)}' for v in (1,3,5,6,7))+f'\n  | _ => {route(4)}',
        chunk=project(p,{172:'more',173:('first',0,1),182:'failed'},
                      {174:'lf',175:'dash',177:'encode',180:'send'},172,
                      {101:'[.next]',171:'[.next]',184:'[.error]'}),
        spaces=','.join(spaces),modes=','.join(modes),mid=constants(146)[0],high=constants(149)[0],tail=constants(152)[0],
        mask=mask,shift=shift,low=low,dce=dce,node=constants(159)[0],ranges='['+','.join(ranges)+']',
        freq=freq,interval=interval,epoch=constants(135)[0],ms=constants(124)[0],ns=constants(125)[0])


def validate(arch,files,out):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn uuid::generate(' in p.read_text()]
    c,_ = group([app],None,'Volumes',2,__name__,{'randomUuid','uuidArg'}.__contains__)
    p = c['randomUuid']
    for pc,part in ((0,'options('),(4,'::info('),(25,'::next('),(29,'::is_empty('),
                    (31,'const 67_u8'),(39,'const 1_usize'),(42,'3: bb44, 5: bb44, otherwise: bb43'),
                    (49,'const 78_u8'),(60,'decode_hex('),(70,'[copy _73, copy _57]'),
                    (73,'digest::md5'),(74,'digest::sha1'),(79,'end: 16_usize'),(82,'::copy_from_slice('),
                    (93,'::confine('),(99,'start: const 0_usize, end: copy _32'),(101,'::next('),
                    (105,'::random_bytes('),(115,'::wall_time('),(125,'promoted[0]'),(136,'promoted[1]'),
                    (159,'_41[10 of 11]'),(161,'::clear('),(171,'::next('),(174,'const 10_u8'),
                    (175,'const 45_u8'),(177,'append_hex_lower('),(180,'write_fd(const 1_i32,')):
        require(part in ' '.join(p[pc]),True)
    for pc in (5,10,40,50,56,65,80,97,111,120,184):
        require('::from_residual(' in p[pc][-1],True)
    helpers = {sig.split('(')[0][3:]:graph(b) for _,sig,b in bodies(app.read_text())
               if sig.startswith(('fn uuid::generate::','fn console_more::value','fn console_more::count'))}
    for fn,part in (('uuid::generate::{closure#0}','const b"rt67ms"'),
                    ('uuid::generate::{closure#3}','const b"nNx"'),
                    ('console_more::value','::rev('),('console_more::value','::find::'),
                    ('console_more::count','from_utf8('),('console_more::count::{closure#0}','::parse::<usize>'),
                    ('console_more::count::{closure#1}','Gt(copy _3, const 0_usize)')):
        require(part in helpers[fn],True)
    ns, = [b for _,sig,b in bodies(app.read_text()) if sig.startswith('fn namespace(')]
    c['namespace'] = instructions(ns)
    for pc,part in ((1,'uuid::decode(move _1)'),(20,'b"6ba7b810-9dad-11d1-80b4-00c04fd430c8"'),
                    (24,'_8[3 of 4] = move _2')):
        require(part in ' '.join(c['namespace'][pc]),True)
    for pc,part in ((0,'::min(move _4, move _5)'),(1,'end: copy _3'),(3,'::copy_from_slice(move _7, move _9)'),
                    (4,'start: copy _3'),(5,'(*_18) = copy _10;')):
        require(part in ' '.join(c['uuidArg'][pc]),True)
    verify(arch,out,'UuidGen',c,{},extract,'options',[
        ('namespace',(16,0),'20_u8','19_u8','spaces[3]? = some ("@x500",20)'),
        ('randomUuid',2,'bb5','bb4','entry true false false = [.parse,.error]'),
        ('randomUuid',9,'bb12','bb13','entry false false true = [.parse,.info,.done]'),
        ('randomUuid',19,'bb24','bb23','modes = [4,4,1,6,7,3,5]'),
        ('randomUuid',(146,0),'32_i32','31_i32','v1 (2^32) = (0,1,0)'),
        ('randomUuid',(152,0),'12_i32','13_i32','v6 4096 = (1,0)'),
        ('randomUuid',27,'bb28','bb29','arguments true true false = [.error]'),
        ('randomUuid',30,'bb32','bb31','arguments false false false = [.error]'),
        ('randomUuid',38,'bb40','bb39','arguments false true true = [.count,.error]'),
        ('randomUuid',48,'bb50','bb49','named true false false false true false = [.space,.error]'),
        ('randomUuid',54,'bb56','bb55','named false true false false true false = [.space,.name,.error]'),
        ('randomUuid',63,'bb65','bb64','named false false true true true false = [.space,.name,.hex,.error]'),
        ('randomUuid',72,'bb73','bb74','named false false false false true false = [.space,.name,.md5,.hash,.copy,.confine]'),
        ('randomUuid',78,'bb80','bb79','named false false false false false true = [.space,.name,.sha1,.hash,.error]'),
        ('randomUuid',89,'bb90','bb92','prepare true false = [.error]'),
        ('randomUuid',95,'bb97','bb96','prepare false true = [.confine,.error]'),
        ('randomUuid',102,'bb104','bb103','row 4 false false false true = [.done]'),
        ('randomUuid',103,'5: bb106','5: bb105','row 5 true true true false = [.format]'),
        ('randomUuid',109,'bb111','bb110','row 4 true true false true = [.entropy,.error]'),
        ('randomUuid',113,'6: bb115','6: bb114','row 6 true false true true = [.entropy,.clock,.error]'),
        ('randomUuid',118,'bb120','bb119','row 7 true false true true = [.entropy,.clock,.error]'),
        ('randomUuid',126,'bb128','bb127','row 7 true false false false = [.entropy,.clock,.error]'),
        ('randomUuid',137,'bb139','bb138','row 1 true false false false = [.entropy,.clock,.error]'),
        ('randomUuid',138,'bb141','bb142','row 1 true false false true = [.entropy,.clock,.one,.node,.format]'),
        ('randomUuid',173,'bb177','bb175','chunk true true false = [.encode,.next]'),
        ('randomUuid',182,'bb184','bb183','chunk false false true = [.lf,.send,.error]'),
        ('randomUuid',(161,1),'15_u8','7_u8','version 15 4 = 79'),
        ('randomUuid',(161,7),'128_u8','64_u8','variant 0 = 128'),
        ('randomUuid',(159,0),'1_u8','0_u8','node 0 = 1'),
        ('randomUuid',(134,1),'100_i64','10_i64','ticks 0 100 = 122192928000000001'),
        ('randomUuid',(125,0),'1000000_i128','1000_i128','millis 0 1000 = 0')])
