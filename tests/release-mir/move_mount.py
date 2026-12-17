"""Project mount checks and move access decisions from the release graphs."""
import re
from graph_group import check_layouts
from launch_path import group, project, verify
from values import bodies, instructions


def extract(code,arch):
    mount, files, pin = (code[key] for key in ('parentMount','forFiles','prepare'))
    def truth(x):
        return str(x).lower()
    def number(block,kind):
        n, = re.findall(r'const (\d+)_'+kind, ' '.join(block))
        return n
    syscall = 291 if arch=='aarch64' else 332
    query = (f'syscall(const {syscall}_i64, move _4, move _5, const 4096_i32, const 4096_u32, move _6)'
             in mount[3][-1] and '_4 = copy ((*_1).0: i32)' in mount[1][0] and
             '(_9.20: u64)' in mount[11][0] and 'Ok(move _14)' in mount[11][1])
    parents = ('iter(copy _3)' in files[11][-1] and '(move _20, copy _2)' in files[12][-1]
               and 'pinned_mount_id(move _118)' in files[17][-1])
    comparison = ('Ne(copy _32, copy _30)' in files[23][1] and 'Some(copy _30)' in files[26][0])
    setter,client,policy = (code[k] for k in ('setExchange','move','filter'))
    carried = ('_119 = copy _25;' in client[106] and 'set_exchange(copy _12, move _119)' in client[106][-1]
               and '_176 = copy _25;' in client[144] and 'rename_exchange(' in client[145][-1]
               and '((*_1).10: bool) = move _3;' in setter[3] and '((*_1).10: bool)' in pin[122][1]
               and 'move _160)' in pin[122][-1] and 'Files(copy _1, copy _5, move _13, move _6)' in files[113][2])
    # x86_64 has an extra syscall branch before the file policy.
    d,nr = (0,276) if arch=='aarch64' else (1,316)
    swap = f'const {nr}_i64, const 48_u32, const 2_u32' in policy[338+d][-1]
    ordinary = ('promoted[13]' in policy[340+d][1] and
                f'const {nr}_i64, const 48_u32,' in policy[340+d][-1])
    same_pin = (all('_34 = const Option::<u64>::None;' in files[k] for k in (8,9)) and
                '_34 = Option::<u64>::Some(copy _30);' in files[26] and
                '_49 = const 4_u64;' in files[37] and
                '_53 = copy ((_34 as Some).0: u64);' in files[46] and
                '_120 = no_retag copy (*_41);' in files[46] and
                'pinned_mount_id(move _120)' in files[46][-1] and
                'Eq(copy _59, copy _53)' in files[49][1] and
                '_121 = no_retag copy (*_41);' in files[56] and 'move _49,' in files[56][-1])
    # Project the flags from the emitted openat filter, including the
    # O_EXCL branch that precedes the descriptor-directory reopen.
    job = '_882' if d else '_880'
    create = ('as Files).0: primitives::files::Job)' in policy[684+d][0]
              and policy[684+d][0].startswith(job+' = ')
              and '&'+job+';' in policy[690+d][0]
              and 'PartialEq>::ne' in policy[690+d][-1] and 'promoted[6]' in policy[690+d][-1]
              and 'ins(const 32_u16, const 0_u8, const 0_u8, const 32_u32)' in policy[692+d][-1]
              and 'ins(const 21_u16, const 0_u8, const 1_u8,' in policy[693+d][-1]
              and 'const sandbox::ALLOW]' in policy[694+d][0])
    reopen = ('&'+job+';' in policy[705+d][0] and
              'PartialEq>::eq' in policy[705+d][-1] and 'promoted[5]' in policy[705+d][-1]
              and 'ins(const 32_u16, const 0_u8, const 0_u8, const 32_u32)' in policy[702+d][-1]
              and 'ins(const 21_u16, const 1_u8, const 0_u8, const 526336_u32)' in policy[703+d][-1]
              and 'const 21_u16, const 0_u8, const 1_u8' in policy[710+d][-1]
              and 'const sandbox::ALLOW, const sandbox::DENY]' in policy[711+d][0])
    def bits(pc):
        return number(files[pc],'u64')
    return dict(
        query=truth(query), mask=number(mount[8],'u32'),
        lookup=project(mount,{4:'failed',8:'present'},{},0,{6:'false',10:'false',11:'true'}),
        follow=truth('Not(move _108)' in pin[79][4] and 'move _107)' in pin[79][-1]),
        tag=number(pin[79],'isize'), carried=truth(carried),
        default=truth('_25 = const false;' in client[12]),
        option=project(client,{45:258},{},45,{38:'false',39:truth('_25 = const true;' in client[39]),40:'false'}),
        flag=number(code['wrapper'][0],'u32'),
        forwarded=truth(f'syscall(const {nr}_i64, move _20, move _21, move _24, move _25, move _4)'
                        in code['syscall'][15][-1]),
        request=project(setter,{0:'requested'},{},0,{1:'job == '+number(setter[1],'isize'),2:'false'}),
        exchange=project(client,{144:'swap'},{},144,{145:'true',155:'false'}),
        read=project(pin,{72:'swap'},{},72,{73:'true',101:'false'}),
        parents=truth(parents), compare=truth(comparison),
        tree=truth('_35 = BitOr(copy _35, copy _48);' in files[37]),
        gate=project(files,{7:'moveJob',8:'moveJob',9:'moveJob',10:'swap'},{},7,{11:'true',29:'false'}),
        step=project(files,{16:'more',19:'failed',20:'saved',23:'different'},{},15,
                     {28:'.narrow',21:'.error',24:'.copy' if 'const false' in files[24][0] else '.narrow',
                      26:'.remember',25:'.again'}),
        src=project(files,{34:3,64:'swap'},{},34,{pc:bits(pc) for pc in (62,63,65,66)}),
        pin=project(files,{37:('dir',16384,0),40:'narrow'},{},37,{42:'0',43:'0',41:bits(41)}),
        dst=project(files,{81:3,84:'swap',91:'narrow',92:'tree'},{},81,
                    {**{pc:bits(pc) for pc in (83,85,86,87,90)},
                     **{pc:'('+bits(96)+' ||| '+bits(pc)+')' for pc in (94,95)}}),
        pinId=truth(same_pin),
        matchPin=project(files,{43:'narrow',44:('regular',32768,0),45:'saved',48:'failed',49:'same'},
                         {},43,{55:'some 0',50:'none',52:'some '+bits(52)}),
        exclusive=number(policy[693+d],'u32'),
        create=truth(create),
        creation=project(policy,{689+d:'readOnly',691+d:'notLink'},{},689+d,
                         {692+d:'true',697+d:'false'}),
        ro=truth(reopen),
        reopen=project(policy,{704+d:'readOnly',706+d:'moveJob'},{},704+d,
                       {pc+d:number(policy[pc+d],'i32') for pc in (708,709)}),
        mode=project(policy,{224+d:'narrow',235+d:'swap'},{},224+d,
                     {234+d:'.copy',338+d:'.swap' if swap else '.invalid',
                      340+d:'.rename' if ordinary else '.invalid'}))


def validate(arch,files,out):
    check_layouts(arch,out,('rustbox_sys',),{
        'primitives::files::Files':'named sys job sealed ancestors source_pins inputs outputs suffix proc link_errors exchange',
        'primitives::files::Job':'Copy Install Link Move Extract Compress Inspect Insert Unload'})
    code,hits = group(files,arch,'Platform',3,__name__,{'parentMount','forFiles','filter'}.__contains__)
    extra,found = group(files,arch,'FileBindings',2,__name__,{'prepare','setExchange'}.__contains__)
    code.update(extra)
    hits.update(found)
    clients = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn mv::run(' in p.read_text()]
    extra,found = group(clients,arch,'Utilities',1,__name__,lambda n:n=='move')
    code.update(extra)
    hits.update(found)
    system, = [p for p in files if p.name.startswith('rustbox_sys-')]
    methods = list(bodies(system.read_text()))
    for name,key in [('rename_exchange','wrapper'),('rename_flags','syscall')]:
        body, = [b for _,sig,b in methods if '>::'+name+'(' in sig]
        code[key] = instructions(body)
    d = 0 if arch=='aarch64' else 1
    verify(arch,out,'MoveMount',code,hits,lambda c:extract(c,arch),'parentMount',(
        ('parentMount',3,'4096_i32','0_i32','query'),
        ('parentMount',4,'bb5','bb7','lookup true true = false'),
        ('parentMount',(8,1),'4096_u32','0_u32','mask = 4096'),
        ('parentMount',8,'bb9','bb11','lookup false false = false'),
        ('parentMount',(11,0),'_9.20','_9.19','query'),
        ('prepare',(79,3),'3_isize','2_isize','follow 3 = false'),
        ('prepare',(79,4),'Not(move _108)','move _108','follow 3 = false'),
        ('prepare',72,'bb101','bb73','readPins true = false'),
        ('prepare',(122,1),'.10:', '.3:', 'carried'),
        ('setExchange',0,'bb1','bb2','requestedSwap true 3'),
        ('setExchange',(1,1),'3_isize','2_isize','requestedSwap true 3'),
        ('move',(12,5),'false','true','disabledInitially'),
        ('move',45,'bb39','bb40','exchangeOption'),
        ('move',(39,0),'true','false','exchangeOption'),
        ('wrapper',0,'2_u32','1_u32','exchangeFlag = 2'),
        ('syscall',15,'move _4','const 0_u32','forwarded'),
        ('move',(106,0),'_25','_22','carried'),
        ('move',144,'bb145','bb155','exchanges true'),
        ('forFiles',(37,-3),'BitOr','BitAnd','tracksTree'),
        ('forFiles',40,'bb41','bb42','extra true true = 8128'),
        ('forFiles',64,'bb65','bb66','source true = 16368'),
        ('forFiles',64,'bb66','bb65','source false = 8240'),
        ('forFiles',8,'bb10','bb29','gate true false'),
        ('forFiles',10,'bb29','bb11','gate true true = false'),
        ('forFiles',12,'copy _2','copy _3','bothParents'),
        ('forFiles',16,'bb28','bb17','step false true false false = .narrow'),
        ('forFiles',19,'bb21','bb20','step true true false false = .error'),
        ('forFiles',20,'bb26','bb23','step true false false false = .remember'),
        ('forFiles',(23,1),'Ne(','Eq(','comparesIDs'),
        ('forFiles',23,'bb24','bb25','step true false true true = .copy'),
        ('forFiles',(24,0),'false','true','step true false true true = .copy'),
        ('forFiles',84,'bb90','bb91','rights true true false = 16368'),
        ('forFiles',91,'bb92','bb93','rights false true false = 16248'),
        ('forFiles',91,'bb93','bb92','rights false false true = 32766'),
        ('forFiles',92,'bb94','bb95','rights false true true = 16376'),
        ('forFiles',11,'copy _3','copy _2','bothParents'),
        ('forFiles',43,'bb55','bb44','pinBits true true true false true = some 0'),
        ('forFiles',44,'32768','16384','pinBits false true true false true = some 16386'),
        ('forFiles',45,'bb55','bb46','pinBits false true false false true = some 0'),
        ('forFiles',(46,1),'_41','_25','samePin'),
        ('forFiles',48,'bb50','bb49','pinBits false true true true true = none'),
        ('forFiles',(49,1),'Eq(','Ne(','samePin'),
        ('forFiles',49,'bb53','bb52','pinBits false true true false false = some 0'),
        ('forFiles',(52,0),'16386','2','pinBits false true true false true = some 16386'),
        ('forFiles',56,'move _49','move _66','samePin'),
        ('forFiles',(8,0),'None','Some(0)','samePin'),
        ('forFiles',(37,-2),'4_u64','0_u64','samePin'),
        ('filter',689+d,f'bb{697+d}',f'bb{690+d}','creation true true = false'),
        ('filter',691+d,f'bb{692+d}',f'bb{696+d}','creation false true'),
        ('filter',692+d,'32_u32','16_u32','checkedCreate'),
        ('filter',693+d,'524481','524353','exclusiveFlags = 524481'),
        ('filter',703+d,'526336','526337','checkedOpen'),
        ('filter',705+d,'promoted[5]','promoted[6]','checkedOpen'),
        ('filter',706+d,f'bb{707+d}',f'bb{709+d}','reopen false true = 526336'),
        ('filter',(708+d,0),'526336','526337','reopen false true = 526336'),
        ('filter',710+d,'1_u8','0_u8','checkedOpen'),
        ('filter',224+d,f'bb{235+d}',f'bb{234+d}','mode true true = .swap'),
        ('filter',235+d,f'bb{338+d}',f'bb{340+d}','mode true true = .swap'),
        ('filter',338+d,'2_u32','1_u32','mode true true = .swap'),
        ('filter',(340+d,1),'promoted[13]','promoted[14]','mode true false = .rename'),
    ))
