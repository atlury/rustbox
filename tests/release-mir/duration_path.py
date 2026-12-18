"""Connect the common floating parser to the first consumers of its result."""
import re
from compose import require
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
    call('nanosleep',5,'syscall(')
    call('nanosleep',11,'::assume_init(')
    call('sumDuration',1,'::checked_add')
    require(c['pause'][50][0],'_40 = const false;')
    require(c['nanosleep'][12][0],'_4 = move _14;')
    def num(name,pc,kind,i=-1):
        value, = re.findall(r'const (\d+)_'+kind,c[name][pc][i])
        return value
    def list_(seq):
        return '['+','.join(seq)+']'
    return dict(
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
        nanos=list_([num('sumDuration',0,'u32',3),num('sumDuration',1,'u32',0)]),
        total=project(c['sumDuration'],{3:'fits'},{5:'saturate',6:'result'},3),
        wait=project(c['nanosleep'],{6:('ok',0,1),9:('interrupted',4,0)},
                     {5:'call',7:'done',8:'error',10:'fail',11:'remaining',12:'replace'},4,
                     {3:'[.again]'}))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    c,hits = {},{}
    for title,path,keys in [('Operands',port,{'floatArg','scanArg','sleep'}),
                            ('SystemTools',port,{'watch'}),('Utilities',port,{'duration'}),
                            ('MacroStream',port,{'format'}),('CoreTools',core,{'sleep','sumDuration'}),
                            ('DurationParser',core,{'localeTime','fallback','plainTime'}),
                            ('Platform',sys,{'nanosleep'})]:
        code,more = group([path],arch if title=='Platform' else None,title,len(keys),__name__,keys.__contains__)
        if title=='Operands':
            code['pause'] = code.pop('sleep')
            more = {k:(m,'pause' if n=='sleep' else n) for k,(m,n) in more.items()}
        c.update(code)
        hits.update(more)
    require('syscall(const '+('101' if arch=='aarch64' else '35')+'_i64,' in c['nanosleep'][5][-1],True)
    verify(arch,out,'DurationPath',c,hits,extract,'floatArg',changes)
    return hits


changes = (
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
    ('sumDuration',3,'bb5','bb6','total false = [.saturate]'),
    ('sumDuration',(1,0),'1000000000','100000000','nanos = [1000000000,1000000000]'),
    ('nanosleep',6,'bb8','bb7','wait false false = [.call,.error,.fail]'),
    ('nanosleep',9,'bb11','bb10','wait false true = [.call,.error,.remaining,.replace,.again]'),
    ('nanosleep',9,'bb10','bb11','wait false false = [.call,.error,.fail]'),
    ('nanosleep',12,'bb3','bb13','wait false true = [.call,.error,.remaining,.replace,.again]'))
