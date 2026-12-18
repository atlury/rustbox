"""Check byte counts, checksum selection and failure propagation in the release."""
import re
from compose import require
from launch_path import group, project, verify
from primitive_bytes import constant


def extract(c):
    p,d,h = c['sum'],c['checksum'],c['chunksRead']
    def number(code,pc):
        n, = re.findall(r'const (\d+)_[ui]\w+',' '.join(code[pc]))
        return n
    def read(code):
        return project(code,{4:'failed',6:('empty',0,1),13:'overflow'},
                       {1:'read',7:'error',10:'count',15:'error'},1,{9:'[.finish]',14:'[.accept]'})
    return dict(
        sums=read(d),chunks=read(h),
        feed=project(h,{19:'failed'},{17:'feed',21:'error'},14,{1:'[.next]'}),
        digest=project(d,{14:'sysv'},{19:'add',24:'rotate'},14,{1:'[.next]'}),
        finish=project(d,{9:'sysv'},{27:'fold',28:'bsd',29:'sysv'},9),
        mapper=project(c['errno'],{0:'overflow'},{},0,{i:number(c['errno'],i) for i in (2,3)}),
        message=project(c['message'],{0:'overflow'},{2:'overflow',3:'original'}),
        large=number(h,11),
        names=project(p,{18:'empty',23:'many',30:'failed'},{19:'stdin',21:'files',24:'name',26:'compare',28:'pin'},
                      18,{31:'[.next]',32:'[.error]'}),
        operand=project(p,{38:'more',42:'failed',95:'prior'},{39:'openFile',41:'attempt'},
                        37,{43:'[.diagnose]',44:'[.line]',96:'[.failure]',97:'[.finish]'}),
        block=project(p,{44:'sysv'},{},44,{i:number(p,i) for i in (45,46)}),
        width=project(p,{48:'sysv'},{},48,{i:number(p,i) for i in (49,50)}),
        line=project(p,{58:'named',66:'broken'},{59:'name',62:'lf',64:'write',68:'error'},58,{37:'[.next]'}),
        diagnostic=project(p,{72:'intro',77:'name',87:'detail'},
                           {43:'intro',73:'name',85:'detail',91:'record',74:'error',79:'error',89:'error'},
                           43,{37:'[.next]'}))


def validate(arch,files,out):
    app, = [f for f in files if f.name.startswith('rustbox_primitives-') and 'fn checksum(' in f.read_text()]
    c,hits = group([app],None,'ConsoleTools',2,__name__,{'sum','checksum'}.__contains__)
    more,sites = group([app],None,'Utilities',1,__name__,{'chunksRead'}.__contains__)
    c.update(more)
    hits.update(sites)
    text = app.read_text()
    calls,wrappers = group([app],None,'SumPath',3,__name__)
    c.update(calls)
    hits.update(wrappers)
    require('_3 = checksum(move _4, move _5)' in c['caller'][0][-1],True)
    require('::map_err::' in c['caller'][1][-1],True)
    require('const "input length overflow"' in c['message'][2][-1],True)
    require('as Read' in c['message'][3][0],True)
    for key in ('checksum','chunksRead'):
        require('::checked_add(' in c[key][10][-1] and '::ok_or' in c[key][11][-1],True)
        require('const 0_u64' in ' '.join(c[key][0]),True)
    require(c['checksum'][11][0],'_18 = SumError::Overflow;')
    require(c['sum'][91][0],'_42 = const true;')
    require('exit(const 1_i32)' in c['sum'][96][-1],True)
    table = ' '.join(constant(text,'sum::run::promoted[2]','&[(u8, &[u8]); 2]')[0])
    require(re.findall(r'const (\d+)_u8',table),['114','115'])
    require(re.findall(r'const b"([^"]*)"',table),['','sysv'])
    require(constant(text,'sum::run::promoted[1]','&core::option::Option<&u8>')[0][0],'_4 = const 115_u8;')
    verify(arch,out,'SumPath',c,hits,extract,'checksum',changes)
    return wrappers


changes = (
    *((key,pc,old,new,test) for key,fn in [('checksum','scan'),('chunksRead','chunks')] for pc,old,new,test in (
        (4,'1: bb7','1: bb6',fn+' true true false = [.read,.error]'),
        (6,'0: bb9','0: bb10',fn+' false true false = [.read,.finish]'),
        (13,'1: bb15','1: bb14',fn+' false false true = [.read,.count,.error]'))),
    ('chunksRead',11,'75_i32','5_i32','tooLarge = 75'),
    ('chunksRead',19,'1: bb21','1: bb20','deliver true = [.feed,.error]'),
    ('errno',(2,0),'75_i32','5_i32','code true = 75'),
    ('message',0,'1: bb2','1: bb3','reason true = [.overflow]'),
    ('checksum',14,'bb17','bb21','digest true = [.add,.next]'),
    ('checksum',9,'bb27','bb28','result true = [.fold,.sysv]'),
    ('sum',18,'bb19','bb21','inputs true false false = [.stdin,.compare,.pin,.next]'),
    ('sum',30,'1: bb32','1: bb31','inputs false true true = [.files,.name,.pin,.error]'),
    ('sum',42,'1: bb43','1: bb44','operand true true false = [.openFile,.attempt,.diagnose]'),
    ('sum',95,'bb96','bb97','operand false false true = [.failure]'),
    ('sum',(45,0),'512_u64','1024_u64','unitSize true = 512'),
    ('sum',(50,0),'5_usize','1_usize','width false = 5'),
    ('sum',58,'bb59','bb62','line true false = [.name,.lf,.write,.next]'),
    ('sum',66,'1: bb68','1: bb67','line false true = [.lf,.write,.error]'),
    ('sum',87,'1: bb89','1: bb88','diagnose false false true = [.intro,.name,.detail,.error]'))
