"""Connect the common floating parser to the first consumers of its result."""
import re
from compose import require
from values import declarations, instructions
from launch_path import group, project, verify


def extract(c):
    def call(name,pc,part):
        require(part in c[name][pc][-1],True)
    for name,pc in [('floatArg',5),('floatArg',11),('scanArg',0),('format',105),('sleep',6)]:
        call(name,pc,'parse_f80(')
    call('format',192,'::map_or')
    call('localeTime',0,'try_parse_sleep_with_sep')
    call('localeTime',1,'::or_else')
    call('fallback',1,'try_parse_sleep_with_sep')
    for name,pc in [('plainTime',0),('duration',0),('pause',34)]:
        call(name,pc,'parse_sleep_duration_locale(')
    call('watch',27,'parse_sleep_duration(')
    call('watch',36,'::clamp')
    call('sleep',18,'suffix_multiplier')
    call('pause',37,'add_sleep_durations')
    call('pause',63,'::nanosleep')
    call('pause',65,'format_error(move _1, move _85, move _86)')
    call('pause',67,'emit_stderr(move _3, move _82)')
    require(c['pause'][65][0],'_80 = copy ((_75 as Err).0: i32);')
    require(c['pause'][65][1],'_85 = core::option::Option::<i32>::Some(copy _80);')
    reason, = re.findall(r'_86 = const b"([a-z ]+)" as &',c['pause'][65][2])
    call('nanosleep',0,'<u64 as Ord>::min(copy _2,')
    require(c['nanosleep'][1][1].startswith('_8 = Gt(copy _2, '),True)
    call('nanosleep',3,'<u32 as Into<i64>>::into(move _3)')
    require(c['nanosleep'][4][0],'_4 = timespec { tv_sec: move _5, tv_nsec: move _7 };')
    call('nanosleep',7,'syscall(')
    call('sumDuration',1,'::checked_add(move _11, move _12)')
    call('sumDuration',2,'::and_then::')
    call('sumValue',0,'::checked_add(move _2, move _3)')
    require(c['sumDuration'][2][0],'_14 = &_6;')
    require(c['sumDuration'][6][1],'_0 = (copy _16, copy _8);')
    fraction, = re.findall(r'_0 = const \(u64::MAX, (\d+)_u32\);',c['sumDuration'][5][0])
    require(c['pause'][50][0],'_40 = const false;')
    require(c['nanosleep'][6][:2],['_11 = &_4;','_13 = &mut _9;'])
    call('nanosleep',6,'_12 = core::mem::MaybeUninit::<timespec>::as_mut_ptr(move _13)')
    call('nanosleep',7,'move _11, move _12)')
    require(c['nanosleep'][13][0],'_16 = copy _9;')
    call('nanosleep',13,'_15 = core::mem::MaybeUninit::<timespec>::assume_init(move _16)')
    source, = re.findall(r'_4 = move (_15|_4);',c['nanosleep'][14][0])
    fields, = re.findall(r'_1 = \[(.+)\];',c['policy'][0][0])
    calls = [c['numbers'][x] for x in fields.split(', ')]
    def num(name,pc,kind,i=-1):
        value, = re.findall(r'const (\d+)_'+kind,c[name][pc][i])
        return value
    def list_(seq):
        return '['+','.join(seq)+']'
    return dict(
        arm=c['arm'],allowed=list_(calls),resume='remaining' if source=='_15' else '_current',
        reason='"'+reason+'"',
        failure=project(c['pause'],{},{65:'report',67:'emit'},65,{69:'[.fail]'}),
        status=list_(num('pause',pc,'i32',0) for pc in (69,71)),
        printing=project(c['floatArg'],{6:'ok',7:('dot',46,0),8:'complete'},
                        {5:'parse',11:'retry'},5,{15:'[.result]'}),
        sequence=project(c['scanArg'],{1:'ok',3:'complete'},{0:'parse'},0,
                         {2:'[.invalid]',4:'[.result]'}),
        macro=project(c['format'],{},{105:'parse',192:'defaultZero'},105,{193:'[.result]'}),
        dots=list_(num(name,pc,'u8') for name,pc in [('floatArg',11),('scanArg',0),('format',105),
                                                        ('fallback',1),('plainTime',0)]),
        fallback=project(c['fallback'],{0:('dot',46,0)},{1:'retry',2:'invalid'}),
        convert=project(c['sleep'],{8:'failed',13:('empty',0,1),15:('one',1,0),20:'badUnit'},
                        {6:'parse',16:'unit',17:'seconds'},6,
                        {11:'[.invalid]',14:'[.invalid]',21:'[.value]',22:'[.invalid]'}),
        timeout=project(c['duration'],{1:'ok',3:('secs',1,0),4:('nanos',1,0)},
                        {0:'duration'},0,{5:'[.invalid]',6:'[.enable]',7:'[.disable]'}),
        watch=project(c['watch'],{30:'error'},{27:'duration',36:'clamp'},27,
                      {32:'[.invalid]',37:'[.result]'}),
        bounds=list_(num('watch',k,'u64') for k in (34,35)),
        collect=project(c['pause'],{36:'ok'},{34:'duration',37:'add',48:'report',50:'bad'},34,
                        {32:'[.next]'}),
        finish=project(c['pause'],{35:'ok',53:'secs',60:'nanos',64:'error'},
                       {57:'report',63:'sleep',67:'report'},35,{58:'[.fail]',69:'[.fail]',71:'[.done]'}),
        fraction=fraction,nanos=list_([num('sumDuration',0,'u32',3),num('sumDuration',1,'u32',0)]),
        total=project(c['sumDuration'],{3:'fits'},{5:'saturate',6:'result'},3),
        maxSec=num('nanosleep',0,'u64'),
        threshold=num('nanosleep',1,'u64',1),
        maxSub=num('nanosleep',2,'i64',0),
        request=project(c['nanosleep'],{1:'large'},{2:'saturate',3:'value'},0,{4:'[.call]'}),
        wait=project(c['nanosleep'],{8:('ok',0,1),11:('interrupted',4,0)},
                     {7:'call',9:'done',10:'error',12:'fail',13:'remaining',14:'replace'},6,
                     {5:'[.again]'}))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    c,hits = {},{}
    for title,path,keys in [('Operands',port,{'floatArg','scanArg','sleep'}),
                            ('SystemTools',port,{'watch'}),('Utilities',port,{'duration'}),
                            ('MacroStream',port,{'format'}),('CoreTools',core,{'sleep','sumDuration'}),
                            ('DurationParser',core,{'localeTime','fallback','plainTime','sumValue'}),
                            ('Platform',sys,{'nanosleep'})]:
        code,more = group([path],arch if title=='Platform' else None,title,len(keys),__name__,keys.__contains__)
        if title=='Operands':
            code['pause'] = code.pop('sleep')
            more = {k:(m,'pause' if n=='sleep' else n) for k,(m,n) in more.items()}
        c.update(code)
        hits.update(more)
    require('syscall(const '+('101' if arch=='aarch64' else '35')+'_i64,' in c['nanosleep'][7][-1],True)
    # Follow Access::Sleep to its promoted slice, including kernel restarts
    # after SIGCONT. Resolve the symbolic entries in this target's libc MIR.
    table,_ = group([sys],arch,'Platform',1,__name__,{'filter'}.__contains__)
    access = declarations(out/(arch+'.types'))[sys.stem]['primitives::Access']
    tag, = [n for name,n,_ in access if name=='Sleep']
    code = table['filter']
    arm = arch=='aarch64'
    branch = code[242 if arm else 243]
    require(' as Process)' in branch[0] and 'primitives::Access' in branch[0],True)
    target, = re.findall(r'\b'+tag+r': bb(\d+)',branch[-1])
    slot, = re.findall(r'const sandbox::filter::promoted\[(\d+)\]',code[int(target)][0])
    body, = re.findall(r'^const sandbox::filter::promoted\['+slot+r'\]: [^\n]+ = \{\n(.*?)^\}',sys.read_text(),re.M|re.S)
    c['policy'] = instructions(body)
    require(c['policy'][0][1:],['_0 = &_1;','return;'])
    libc, = [p for p in files if p.name.startswith('libc-')]
    c['numbers'] = {'const libc::'+name:value for name,value in re.findall(
        r'^const (SYS_\w+): i64 = const (\d+)_i64;',libc.read_text(),re.M)}
    c['arm'] = str(arm).lower()
    verify(arch,out,'DurationPath',c,hits,extract,'floatArg',changes)
    return hits


changes = (
    ('policy',(0,0),', const libc::SYS_restart_syscall','','allowed = kernelCalls'),
    ('policy',(0,0),'SYS_nanosleep','SYS_restart_syscall','allowed = kernelCalls'),
    ('nanosleep',(14,0),'move _15','move _4','resume 100 7 = 7'),
    ('floatArg',8,'bb9','bb10','printing true true false = [.parse,.result]'),
    ('floatArg',7,'bb11','bb12','printing false false false = [.parse,.retry,.result]'),
    ('scanArg',3,'bb5','bb4','sequence true false = [.parse,.invalid]'),
    ('scanArg',1,'bb3','bb2','sequence true true = [.parse,.result]'),
    ('format',105,'46_u8','44_u8','dots = [46,46,46,46,46]'),
    ('plainTime',0,'46_u8','44_u8','dots = [46,46,46,46,46]'),
    ('fallback',0,'bb1','bb2','retry false = [.retry]'),
    ('sleep',8,'bb11','bb10','convert true true false false = [.parse,.invalid]'),
    ('sleep',13,'bb17','bb15','convert false true false false = [.parse,.seconds,.value]'),
    ('sleep',15,'bb14','bb16','convert false false false false = [.parse,.invalid]'),
    ('sleep',20,'bb22','bb21','convert false false true true = [.parse,.unit,.invalid]'),
    ('duration',1,'bb5','bb3','timeout false true false = [.duration,.invalid]'),
    ('duration',4,'bb6','bb7','timeout true false true = [.duration,.enable]'),
    ('duration',3,'bb6','bb4','timeout true true false = [.duration,.enable]'),
    ('watch',30,'bb32','bb31','poll true = [.duration,.invalid]'),
    ('watch',34,'100_u64','1_u64','bounds = [100,86400]'),
    ('watch',35,'86400_u64','864_u64','bounds = [100,86400]'),
    ('pause',36,'bb39','bb37','collect false = [.duration,.report,.bad,.next]'),
    ('pause',35,'bb54','bb53','finish false true true false = [.report,.fail]'),
    ('pause',53,'bb59','bb60','finish true true false false = [.sleep,.done]'),
    ('pause',60,'bb61','bb62','finish true false true false = [.sleep,.done]'),
    ('pause',(65,2),'cannot sleep','cannot read realtime clock','reason = "cannot sleep"'),
    ('pause',66,'bb67','bb68','failure = [.report,.emit,.fail]'),
    ('pause',(69,0),'1_i32','0_i32','status = [1,0]'),
    ('pause',64,'bb65','bb70','finish true false true true = [.sleep,.report,.fail]'),
    ('sumDuration',(5,0),'999999999_u32','0_u32',
     'combine 18446744073709551615 999999999 0 1 = ceiling'),
    ('sumDuration',3,'bb5','bb6','total false = [.saturate]'),
    ('sumDuration',(1,0),'1000000000','100000000','nanos = [1000000000,1000000000]'),
    ('nanosleep',0,'9223372036854775807','9223372036854775806','maxSec = 9223372036854775807'),
    ('nanosleep',(1,1),'9223372036854775807','9223372036854775806','threshold = 9223372036854775807'),
    ('nanosleep',1,'bb2','bb3','clipped 9223372036854775808 0 = 9223372036854775807999999999'),
    ('nanosleep',1,'bb3','bb2','clipped 9223372036854775807 0 = 9223372036854775807000000000'),
    ('nanosleep',(2,0),'999999999','0','clipped 9223372036854775808 0 = 9223372036854775807999999999'),
    ('nanosleep',8,'bb10','bb9','wait false false = [.call,.error,.fail]'),
    ('nanosleep',11,'bb13','bb12','wait false true = [.call,.error,.remaining,.replace,.again]'),
    ('nanosleep',11,'bb12','bb13','wait false false = [.call,.error,.fail]'),
    ('nanosleep',14,'bb5','bb15','wait false true = [.call,.error,.remaining,.replace,.again]'))
