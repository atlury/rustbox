"""Separate the timeout monitor's delivery path from its potentially blocked reporter."""
from compose import require
from launch_path import group, project, verify


def delivery(m, entry, child, loop):
    # Start at the join after arming any grace period. The original monitor
    # called the reporter directly here. Keep that operation observable.
    events = {pc:'report' for pc,b in enumerate(m) if '::call_mut(' in b[-1]}
    for pc,b in enumerate(m):
        if 'write_all(' in b[-1]:
            events[pc] = 'queue' if 'write_all(const 1_i32,' in b[-1] else 'report'
    for offset,label in ((0,'child'),(2,'group'),(4,'resumeChild'),(6,'resumeGroup')):
        block = m[child+offset]
        require('kill(' in block[-1],True)
        require(any('Neg(' in op for op in block),offset in (2,6))
        require('const 18_i32' in block[-1],offset>=4)
        events[child+offset] = label
    def route(sig):
        return project(m,{entry:'verbose',child+1:'foreground',child+3:sig},events,entry,{loop:'[]'})
    return f'(if kill then {route(9)} else if cont then {route(18)} else {route(15)})'


def extract(c):
    m,t = c['monitor'],c['timeout']
    require(m[133][:3],['_150 = copy _118;','_149 = move _150 as u8 (IntToInt);','_148 = [move _149];'])
    require(m[55][0],m[58][0].replace('_69','_66'))
    require(m[55][0],'_66 = copy (_30.0: i32);')
    require('libc::read(move _48, move _49, const 1_usize)' in m[38][-1],True)
    require('::call_mut(' in m[41][-1],True)
    require('reap(move _116, const 0_i32)' in t[107][-1],True)
    setup = {21:'pipe',25:'fork',52:'isolate',55:'nonblock' if '4_i32, const 2048_i32' in m[55][-1] else 'blocking',
             58:'bind' if 'const 1_i32' in m[58][-1] else 'wrong',63:'closeWrite',64:'closeRead'}
    return dict(
        setup=project(m,{17:'verbose',22:'pipeErr',26:1,50:'forkErr',53:'groupErr',56:'flagErr',59:'dupErr'},
                      setup,17,{66:'[.ready]',23:'[.fail]',61:'[.fail]'}),
        writer=project(m,{26:0,32:'failed'},{27:'closeWrite',28:'stdin',29:'stdout',30:'confine'},26,
                       {34:'[.fail]',37:'[.read]'}),
        read=project(m,{39:'byte',43:('eof',0,1),45:('intr',4,1)},{38:'read',41:'report',158:'done',46:'fail'},
                     38,{37:'[.again]',47:'[]'}),
        grace=project(m,{124:'present',127:'failed'},{125:'deadline',128:'arm' if '_82 = const 9_i32;' in m[128] else 'wrong'},
                      123,{132:'[.send]',129:'[.fail]'}),
        send=delivery(m,132,135,73),
        finish=project(t,{98:'failed',99:('gone',10,1),105:'writer'},
                       {101:'terminate',102:'reap',106:'closeWrite',107:'join'},98,{110:'[]'}))


def validate(arch,files,out):
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    c,hits = group([sys],None,'SystemCalls',2,__name__,{'monitor','timeout'}.__contains__)
    ready = 'setup true false false false false false = [.pipe,.fork,.isolate,.nonblock,.bind,.closeWrite,.closeRead,.ready]'
    sent = 'dispatch true false false false = [.queue,.child,.group,.resumeChild,.resumeGroup]'
    verify(arch,out,'TimeoutPath',c,hits,extract,'monitor',(
        ('monitor',53,'bb55','bb58',ready),
        ('monitor',55,'2048_i32','0_i32',ready),
        ('monitor',56,'bb57','bb58','(setup true false false false true false).getLast? = some .fail'),
        ('monitor',58,'1_i32','2_i32',ready),
        ('monitor',27,'bb28','bb30','worker false = [.closeWrite,.stdin,.stdout,.confine,.read]'),
        ('monitor',39,'bb40','bb49','receive true false false = [.read,.report,.again]'),
        ('monitor',43,'bb158','bb48','receive false true false = [.read,.done]'),
        ('monitor',45,'bb48','bb46','receive false false true = [.read,.again]'),
        ('monitor',(128,1),'9_i32','15_i32','escalate true false = [.deadline,.arm,.send]'),
        ('monitor',133,'1_i32','2_i32',sent),
        ('monitor',134,'bb135','bb136',sent),
        ('monitor',136,'bb144','bb137','dispatch true true false false = [.queue,.child]'),
        ('monitor',138,'9: bb140','9: bb139','dispatch true false true false = [.queue,.child,.group]'),
        ('timeout',99,'bb104','bb101','finish true true false = []'),
        ('timeout',105,'bb106','bb107','finish false false true = [.closeWrite,.join]')))
    return hits
