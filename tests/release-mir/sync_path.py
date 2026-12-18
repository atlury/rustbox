"""Follow the sync option loop, Linux mode selection and file descriptor lifetime."""
import re
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify
from primitive_bytes import constant
from values import bodies, instructions


def extract(c,arch):
    s,f,o,d = (c[key] for key in ('sync','flush','openFlush','doFlush'))
    def event(tag,flag=0):
        return project(s,{9:tag,11:flag},{12:'version',13:'help',15:'send',18:'send',
                       20:'filesystem',21:'data'},9,{7:'[.again]'})
    def access(kind):
        return project(o,{3:'missing',9:'bad',11:kind,18:'readErr',22:'writeErr'},
                       {2:'pin',4:'fail',6:'stat',12:'fail',14:'reject',15:'proc',
                        17:'read',21:'write',23:'firstError',26:'ready release',28:'release'})
    def flags(i):
        n, = re.findall(r'const (\d+)_i32',o[i][-1])
        return n
    def route(i):
        return project(f,{7:i,36:'denied',39:'denied',22:'bad'},
                       {20:'fail',23:'fail',34:'policy',19:'policy',40:'systemWide'},
                       7,{26:'[.each]'})
    def number(tag):
        numbers = {}
        for pc in range(16,20):
            numbers[pc], = re.findall(r'const (\d+)_i64',' '.join(f[pc]))
        return project(f,{7:tag},{},7,numbers)
    for pc,assignment in [(20,'_12 = const true;'),(21,'_11 = const true;'),
                          (75,'_0 = const 1_i32;'),(28,'_0 = const 1_i32;'),
                          (36,'_0 = const 1_i32;'),(55,'_0 = const 1_i32;')]:
        require(s[pc][0],assignment)
    require(s[53][1],'_0 = const 0_i32;')
    require(s[5][2:4],['_11 = const false;','_12 = const false;'])
    for i,tag in enumerate(['All','File','Data','Fs']):
        require(f[19-i][0],f'_39 = const Access::Sync{tag};')
    choices = {}
    for i in (41,43,45,46):
        mode, = re.findall(r'(\w+);$',s[i][0])
        choices[i] = '.'+mode.lower()
    return dict(
        entry=project(s,{2:'bad'},{1:'parse',4:'fail'},0,{7:'[.again]'}),
        help=event(1),version=event(2),data=event(0,100),fs=event(0,102),
        choice=project(s,{10:'data',23:'fs',30:'empty',31:'data',40:'empty',42:'fs',44:'data'},
                       {},10,{24:'.conflict',32:'.missing',**choices}),
        call=project(s,{51:'bad'},{50:'flush',54:'diagnose',55:'fail'},49,{60:'[.each]'}),
        report=project(s,{61:'more',62:'failed'},{66:'quote',73:'diagnose',75:'fail'},
                       61,{60:'[.again]',63:'[.done]'}),
        arm=str(arch=='aarch64').lower(),
        numbers='['+','.join(number(i) for i in range(4))+']',
        routes='['+','.join(route(i) for i in range(4))+']',
        prepare=project(f,{4:'more',9:'invalid'},{6:'path',10:'acquire',11:'fail',13:'save'},
                        4,{3:'[.again]',7:'[.policy]'}),
        flags='['+','.join(flags(i) for i in (2,17,21))+']',
        cycle=project(s,{8:'present'},{7:'step'},7,{10:'[.choose]',9:'[.event]'}),
        before=project(f,{}, {26:'iterator',27:'map',28:'collect',29:'ready'},26),
        finish=project(s,{61:'more',62:'bad'},{60:'step',73:'diagnose'},60,{77:'[.again]',63:'[.done]'}),
        regular=access(32768),directory=access(16384),other=access(4096),
        flush=project(d,{1:'unavailable',6:'bad'},{3:'flush',4:'fail',7:'save',10:'forget',11:'close',12:'finish'}),
        close=project(c['closed'],{0:'bad'},{1:'fail',3:'done'}))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    system, = [p for p in files if p.name.startswith('rustbox_sys-')]
    check_layouts(arch,out,('rustbox_sys',),{'primitives::flush::Flush':'All File Data Filesystem'})
    c,hits = group([port],arch,'Operands',1,__name__,lambda n:n=='sync')
    names = {'flush','openFlush','doFlush'}
    code,more = group([system],arch,'FileBindings',3,__name__,names.__contains__)
    c.update(code)
    hits.update(more)
    text = port.read_text()
    spec, = re.findall(r"^const ports::sync::SPECS: \[OptSpec<'_>; 2\] = \{\n(.*?)^}",text,re.M|re.S)
    require(re.findall(r'const "([^"]+)"',spec),['data','file-system'])
    require(re.findall(r'::flag\(move _\d+, const (\d+)_u8\)',spec),['100','102'])
    require(constant(text,'ports::sync::run::promoted[1]',"&[OptSpec<'_>; 2]"),
            [['_1 = const ports::sync::SPECS;','_0 = &_1;','return;']])
    closed, = [instructions(b) for _,sig,b in bodies(system.read_text())
               if sig.startswith('fn flush::flush::{closure#1}::{closure#0}(')]
    require(closed,[['_6 = no_retag copy (_1.0: &i32);','_4 = copy (*_6);','_3 = Lt(move _4, const 0_i32);',
                     'switchInt(move _3) -> [0: bb3, otherwise: bb1];'],
                    ['_5 = errno() -> [return: bb2, unwind unreachable];'],
                    ['_0 = Result::<(), i32>::Err(move _5);','goto -> bb4;'],
                    ['_0 = const Result::<(), i32>::Ok(());','goto -> bb4;'],['return;']])
    c['closed'] = closed
    number = '82' if arch=='aarch64' else '74'
    verify(arch,out,'SyncPath',c,hits,lambda code:extract(code,arch),'sync',(
        ('sync',2,'bb4','bb5','entry true = [.parse,.fail]'),
        ('sync',8,'bb9','bb10','cycle true = [.step,.event]'),
        ('sync',9,'1: bb13','1: bb12','help = [.help,.send]'),
        ('sync',9,'2: bb12','2: bb13','version = [.version,.send]'),
        ('sync',11,'100: bb21','100: bb20','dataFlag = [.data,.again]'),
        ('sync',11,'102: bb20','102: bb21','fsFlag = [.filesystem,.again]'),
        ('sync',23,'bb24','bb29','choice true true false = .conflict'),
        ('sync',31,'bb32','bb37','choice true false true = .missing'),
        ('sync',40,'bb41','bb42','choice false true true = .all'),
        ('sync',42,'bb43','bb44','choice false true false = .filesystem'),
        ('sync',44,'bb45','bb46','choice true false false = .data'),
        ('sync',51,'bb52','bb53','call true = [.flush,.diagnose,.fail]'),
        ('sync',62,'bb64','bb77','report true true = [.quote,.diagnose,.fail,.again]'),
        ('flush',7,'1: bb18','1: bb17','numbers[1]? = some '+number),
        ('flush',28,'bb29','bb33','batch = [.iterator,.map,.collect,.ready]'),
        ('flush',9,'bb11','bb10','prepare true true = [.path,.fail]'),
        ('flush',(18,1),number+'_i64','0_i64','numbers[1]? = some '+number),
        ('flush',39,'bb20','bb40','(routes true false)[0]? = some [.policy,.fail]'),
        ('flush',22,'bb23','bb25','(routes false true)[0]? = some [.policy,.systemWide,.fail]'),
        ('openFlush',2,'2621440','524288','flags[0]? = some 0x280000'),
        ('openFlush',17,'526336','524288','flags[1]? = some 0x80800'),
        ('openFlush',21,'526337','526336','flags[2]? = some 0x80801'),
        ('openFlush',11,'otherwise: bb14','otherwise: bb15','other false false = [.pin,.stat,.reject,.release]'),
        ('openFlush',18,'bb19','bb25','regular false false true true = [.pin,.stat,.proc,.read,.write,.firstError,.release]'),
        ('openFlush',22,'bb23','bb24','directory false false true true = [.pin,.stat,.proc,.read,.write,.firstError,.release]'),
        ('doFlush',1,'bb4','bb3','handle true false = [.fail]'),
        ('doFlush',6,'bb7','bb9','handle false true = [.flush,.save,.forget,.close,.finish]'),
        ('doFlush',10,'bb11','bb12','handle false false = [.flush,.forget,.close,.finish]'),
        ('closed',0,'bb1','bb3','closeResult true = [.fail]')))
    return hits
