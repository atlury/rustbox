"""Which implicit configuration inputs can reach a readable open?"""
import re
from compose import require
from launch_path import group, project, verify


def tzif(c):
    block = c['tzifBlock']
    require(block[60][0],'_69 = core::ops::Range::<usize> { start: const 0_usize, end: copy _39 };')
    require('::next(move _72)' in block[62][-1],True)
    require('be_i64(move _81)' in block[67][-1] and 'be_i32(move _87)' in block[74][-1],True)
    require('Vec::<i64>::push(move _92, move _84)' in block[81][-1],True)
    require(block[82],['goto -> bb62;'])
    require('::checked_add(move _95, move _39)' in block[65][-1],True)
    require(block[85][1],'_98 = Gt(copy _97, copy _5);')
    require(block[89][0],'_101 = core::ops::Range::<usize> { start: move _174, end: copy _97 };')
    require('::to_vec(move _100)' in block[90][-1],True)
    require(block[152][:2],['_178 = move _67;','_179 = move _99;'])
    path = c['resolve']
    require('_14 = discriminant(' in path[2][-2] and 'as Tzif).3:' in path[2][-2],True)
    require('::last(move _18)' in path[9][-1],True)
    require(path[10][0],'_20 = &_2;')
    require('::is_none_or::' in path[10][-1] and '(move _17, move _19)' in path[10][-1],True)
    require('PosixTz::resolve_ref(move _15, copy _2)' in path[12][-1],True)
    require(path[16][0],'_24 = &_2;')
    require('_21 = ' in path[16][-1] and '::partition_point::' in path[16][-1],True)
    require('switchInt(copy _21)' in path[17][-1],True)
    require('::index(move _11, move _28)' in path[19][-1],True)
    require('::from(move _26)' in path[20][-1] and '::get::<usize>(move _30, move _25)' in path[23][-1],True)
    require(c['zoneType'][1][0],'_0 = (move _3, move _4, copy _5);')
    first, = re.findall(r'_25 = const (\d+)_usize;',path[18][0])
    back, = re.findall(r'_28 = Sub\(copy _21, const (\d+)_usize\);',path[19][0])
    last, = re.findall(r'_0 = (Ge|Gt)\(move _4, copy _3\);',c['footerTest'][0][-2])
    past, = re.findall(r'_0 = (Le|Lt)\(copy _3, move _4\);',c['pastTest'][0][-2])
    return dict(last='≥' if last=='Ge' else '>',past='≤' if past=='Le' else '<',back=back,
        step=project(block,{63:'more',64:'wide',69:'failed',76:'failed'},
                     {67:'wide',74:'narrow',81:'push'},62,
                     {65:'[.indices]',71:'[.error]',78:'[.error]',82:'[.next]'}),
        indices=project(block,{84:'overflow',85:'short'},{65:'add',90:'copy'},65,
                        {86:'[.error]',88:'[.error]',91:'[]'}),
        select=project(path,{2:'footer',11:'inTail now last',17:('pos = 0',0,1)},{},2,
                       {12:'none',18:'some '+first,19:'some (index (pos - previous))'}))


def seasonal(c):
    rule,season = c['priorDay'],c['season']
    def number(pattern,line):
        value, = re.findall(pattern,line)
        return value
    require(rule[7][:2],['_6 = Sub(move _7, move _8);','_10 = Sub(copy _1, copy _6);'])
    require('civil_from_days(copy _9)' in rule[8][-1] and 'rule_day(copy _11, copy _3)' in rule[9][-1],True)
    require('rule_day(move _15, move _3)' in rule[12][-1] and '_0 = Add(move _16, copy _6);' in rule[14],True)
    require('last_transition(copy _8, move _10, move _11)' in season[4][-1],True)
    require('last_transition(move _8, move _13, move _14)' in season[5][-1],True)
    threshold = number(r'_14 = (Le|Lt)\(copy _13, copy _9\);',rule[10][0])
    order = number(r'_15 = (Ge|Gt)\(copy _9, copy _12\);',season[6][0])
    return dict(period=number(r'rem_euclid\(move _2, const (\d+)_i64',season[3][-1]),
        divisor=number(r'div_euclid\(move _10, const (\d+)_i64',rule[7][-1]),
        scale=number(r'Mul\(move _13, const (\d+)_i64',rule[14][0]),
        backYears=number(r'Sub\(copy _11, const (\d+)_i64',rule[12][0]),
        ruleChoice=project(rule,{10:'day year '+('≤' if threshold=='Le' else '<')+' today'},
                           {},10,{11:'day year',12:'day (year - yearsBack)'}),
        summer=project(season,{6:'start '+('≥' if order=='Ge' else '>')+' finish'}, {},6,
                       {8:'true',10:'false'}))


def extract(c):
    def mode(name):
        call = c[name][0][-1]
        require('Sys::input(move _1, move _2, const ' in call,True)
        return call.split('const ')[1].split(')')[0]
    def lookup(name,gate,success,fail,reader):
        code = c[name]
        require('b"/etc/localtime"' in ' '.join(code[5]) and reader in code[5][-1],True)
        require('::utc()' in code[fail][-1],True)
        return project(code,{1:'env',gate:'failed'},{5:'localFile'},1,
                       {2:'[.env]',success:'[.decode]',fail:'[.utc]'})
    r = c['regularInput']
    require('Operand::regular_size(copy _1)' in r[0][-1] and 'Operand::open(move _1)' in r[7][-1],True)
    require('::Err(const 13_i32)' in r[5][0] and 'const 1_isize' in r[3][1],True)
    require(c['inputKind'][2][1],'_10 = &_2;')
    require('{ name: copy _10 }' in c['inputKind'][2][2],True)
    require('::open_regular(move _12)' in c['inputKind'][5][-1],True)
    require('::open(move _12)' in c['inputKind'][6][-1],True)
    require('::config_reader(' in c['localeLoad'][27][-1],True)
    cfg = c['configBytes']
    require('Operand::explicit(move _1)' in cfg[0][-1] and 'Operand::open_regular(move _4)' in cfg[1][-1],True)
    require('read_contents(move _8)' in cfg[5][-1] and '::from_residual(' in cfg[6][-1],True)
    require('::config_bytes(copy _1)' in c['timezone'][4][-1],True)
    root = c['rootedReader']
    require('rooted_pin(move _1, move _2)' in root[0][-1],True)
    require('_13 = copy (_3.0: i32);' in root[8] and 'stat(move _13)' in root[8][-1],True)
    require('const 61440_u32' in root[11][-2] and '32768: bb' in root[11][-1],True)
    require(root[16][0],'_18 = &_3;')
    require('reopen(move _18)' in root[16][-1],True)
    zone = c['zoneFile']
    require('b"/usr/share/zoneinfo/"' in zone[0][-1] and 'pin_directory(' in zone[5][-1],True)
    require('rooted_reader(move _21, move _7)' in zone[11][-1] and 'read_contents(move _27)' in zone[22][-1],True)
    clock = c['localClock']
    require('local_zone(move _1)' in clock[0][-1] and '::resolve_utc(move _6, copy _2)' in clock[1][-1],True)
    require(clock[2][0],'_4 = copy (_5.0: i32);')
    require('saturating_add(move _2, move _3)' in clock[3][-1],True)
    # The environment value and the loaded file bytes have independent lifetimes.
    date = c['dateZone']
    require(date[3][0],'_11 = &(*_1);')
    require('{ sys: copy _11 }' in date[3][1],True)
    for take,release,owner in ((2,4,'_6'),(9,11,'_17')):
        require(date[take][0].startswith(owner+' = move ') and ' = &'+owner+';' in ' '.join(date[take]),True)
        require(date[release][-1].startswith('drop('+owner+')'),True)
    # The same parser serves standard, daylight and transition times.
    def limit(key,pc):
        hours, = re.findall(r'parse_hms_offset\(move _\d+, const (\d+)_u8\)',c[key][pc][-1])
        return hours
    hms = c['hms']
    require('::from(move _2)' in hms[35][-1],True)
    require(hms[36][0],'_35 = Gt(copy _50, move _36);')
    require('::None;' in hms[42][0] and '::Some(' in hms[43][-2],True)
    def constant(pc,i):
        n, = re.findall(r'const (\d+)_i32',hms[pc][i])
        return n
    return dict(**tzif(c),**seasonal(c),stdLimit=limit('posix',9),dstLimit=limit('posix',26),ruleLimit=limit('slash',4),
        local=project(clock,{},{0:'zone',1:'resolve',3:'add'}),
        rooted=project(root,{2:'failed',4:'present',10:'badStat',11:('regular',32768,0)},
                       {0:'pin',5:'error',8:'stat',12:'error',15:'error',16:'openFile'}),
        file=project(zone,{3:'outside',10:'noDir',16:'failed',21:'missing'},
                     {5:'pin',6:'error',11:'zoneRoot',12:'error',18:'error',22:'read',23:'error'}),
        magnitude=project(hms,{36:'h > limit',38:'m > '+constant(38,1),40:'s > '+constant(40,1)},
                          {},35,{42:'none',43:f'some (h*{constant(43,0)} + m*{constant(43,1)} + s)'}),
        config=mode('configReader'),stream=mode('streamReader'),
        kind=project(c['inputKind'],{4:'config'},{},4,{5:'[.check]',6:'[.openFile]'}),
        regular=project(r,{1:'failed',3:'regular'},{0:'stat',5:'error',7:'openFile'}),
        configBytes=project(cfg,{3:'failed'},{0:'pin',1:'check',5:'read',6:'error'}),
        zone=project(c['timezone'],{1:'other'},{2:'zoneRoot'},stops={4:'readConfig failed'}),
        accounts=str(['::config_bytes(' in c[n][pc][-1] for n,pc in account_sites]).lower(),
        lifetime=project(date,{1:'env',8:'failed'},{2:'take',3:'useBytes',4:'release',
                                                   9:'take',10:'useBytes',11:'release'}),
        date=lookup('dateZone',8,9,12,'::config_reader('),
        common=lookup('tz',7,8,11,'::timezone_bytes('),
        ports=lookup('zone',7,8,11,'::timezone_bytes('))


# Fixed by the caller graphs, including both compiled pinky branches.
account_sites = (('pinky',35),('pinky',115),('who',120),('who',126),
                 ('colon',2),('chown',63),('chown',65),('install',124),('install',138),
                 ('list',466),('list',475),('chroot',72),('chroot',74))


def validate(arch,files,out):
    files = [p for p in files if p.name.startswith(('rustbox_sys-','rustbox_primitive_core-')) or
             p.name.startswith('rustbox_primitives-') and 'fn load_current_tz(' in p.read_text()]
    code,hits = group(files,None,'ZonePath',12,__name__)
    hits = {k:v for k,v in hits.items() if v[1] not in ('footerTest','pastTest','zoneType','season')}
    rooted,links = group(files,arch,'Platform',1,__name__,{'rootedReader'}.__contains__)
    code.update(rooted)
    hits.update(links)
    clock,_ = group(files,None,'TimeTools',6,__name__,{'priorDay','hms','posix','slash','resolve','tzifBlock'}.__contains__)
    code.update(clock)
    for title,name in [('FileBindings','timezone'),('TextStreams','tz'),('Volumes','zone'),('TimeTools','localeLoad')]:
        bodies,_ = group(files,None,title,1,__name__,{name}.__contains__)
        code.update(bodies)
    for title,names in [('ConsoleTools',{'who','pinky'}),('FileOps',{'colon','chown','install'}),
                        ('Listings',{'list'}),('Utilities',{'chroot'})]:
        group_arch = arch if title=='FileOps' else None
        callers,_ = group(files,group_arch,title,len(names),__name__,names.__contains__)
        code.update(callers)
    verify(arch,out,'ZonePath',code,hits,extract,'localClock',(
        ('season',3,'12622780800_i64','12622780799_i64','reduce (-1) = 12622780799'),
        ('season',(6,0),'Ge(','Gt(','summer 0 0 = true'),
        ('season',6,'0: bb9','0: bb7','summer 0 1 = false'),
        ('priorDay',7,'86400_i64','86401_i64','latest 86400 0 1 id = 86400'),
        ('priorDay',(10,0),'Le(','Lt(','latest 86400 0 1 id = 86400'),
        ('priorDay',10,'0: bb12','0: bb11','latest (-1) 0 0 id = -86400'),
        ('priorDay',(12,0),'1_i64','2_i64','latest (-1) 0 0 id = -86400'),
        ('priorDay',(14,0),'86400_i64','86401_i64','latest 86400 0 1 id = 86400'),
        ('tzifBlock',63,'0: bb65','0: bb64','step false true false = [.indices]'),
        ('tzifBlock',64,'bb66','bb73','step true true false = [.wide,.push,.next]'),
        ('tzifBlock',69,'1: bb71','1: bb70','step true true true = [.wide,.error]'),
        ('tzifBlock',76,'1: bb78','1: bb77','step true false true = [.narrow,.error]'),
        ('tzifBlock',80,'bb81','bb82','step true false false = [.narrow,.push,.next]'),
        ('tzifBlock',84,'1: bb86','1: bb85','indices true false = [.add,.error]'),
        ('tzifBlock',85,'bb88','bb89','indices false true = [.add,.error]'),
        ('tzifBlock',85,'bb89','bb88','indices false false = [.add,.copy]'),
        ('resolve',2,'1: bb8','1: bb15','choice true 0 none 0 id = none'),
        ('resolve',2,'0: bb15','0: bb8','choice false 0 none 0 id = some 0'),
        ('resolve',11,'bb12','bb14','choice true 0 none 0 id = none'),
        ('resolve',11,'bb14','bb12','choice true 0 (some 1) 0 id = some 0'),
        ('resolve',(18,0),'0_usize','1_usize','choice false 0 (some 1) 0 id = some 0'),
        ('resolve',(19,0),'1_usize','0_usize','choice false 0 (some 0) 1 id = some 0'),
        ('footerTest',(0,-2),'Ge(','Gt(','choice true 1 (some 1) 1 id = none'),
        ('pastTest',(0,-2),'Le(','Lt(','position 5 [1,5,8] = 2'),
        ('localClock',0,'bb1','bb3','localTime = [.zone,.resolve,.add]'),
        ('zoneFile',3,'1: bb6','1: bb5','file true false false false = [.error]'),
        ('zoneFile',10,'1: bb12','1: bb11','file false true false false = [.pin,.error]'),
        ('zoneFile',16,'1: bb18','1: bb17','file false false true false = [.pin,.zoneRoot,.error]'),
        ('zoneFile',21,'1: bb23','1: bb22','file false false false true = [.pin,.zoneRoot,.error]'),
        ('rootedReader',4,'0: bb7','0: bb8','rooted false false false true = [.pin]'),
        ('rootedReader',10,'1: bb12','1: bb11','rooted false true true true = [.pin,.stat,.error]'),
        ('rootedReader',11,'bb14','bb16','rooted false true false false = [.pin,.stat,.error]'),
        ('rootedReader',11,'bb16','bb14','rooted false true false true = [.pin,.stat,.openFile]'),
        ('posix',9,'24_u8','25_u8','stdLimit = 24'),
        ('posix',26,'24_u8','25_u8','dstLimit = 24'),
        ('slash',4,'167_u8','24_u8','ruleLimit = 167'),
        ('hms',36,'bb37','bb43','magnitude stdLimit 25 0 0 = none'),
        ('hms',38,'bb39','bb43','magnitude dstLimit 0 2147483647 0 = none'),
        ('hms',40,'bb41','bb43','magnitude ruleLimit 0 1 2147483647 = none'),
        ('hms',(38,1),'59_i32','60_i32','magnitude stdLimit 0 60 0 = none'),
        ('hms',(40,1),'59_i32','60_i32','magnitude stdLimit 0 0 60 = none'),
        ('hms',(43,0),'3600_i32','360_i32','magnitude ruleLimit 167 59 59 = some 604799'),
        ('hms',(43,1),'60_i32','6_i32','magnitude stdLimit 24 59 59 = some 89999'),
        ('regularInput',1,'1: bb2','1: bb6','admit true true = [.stat,.error]'),
        ('regularInput',3,'bb4','bb6','admit false false = [.stat,.error]'),
        ('regularInput',3,'bb6','bb4','admit false true = [.stat,.openFile]'),
        ('inputKind',4,'bb5','bb6','kind true = [.check]'),
        ('configReader',0,'true','false','kind configMode = [.check]'),
        ('streamReader',0,'false','true','kind streamMode = [.openFile]'),
        ('timezone',1,'bb4','bb2','zone false true = [.pin,.check,.error]'),
        ('configBytes',3,'bb6','bb5','zone false true = [.pin,.check,.error]'),
        *((name,pc,'::config_bytes(','::named_read(','accounts.all id = true') for name,pc in account_sites),
        ('dateZone',3,'bb4','bb6','lifetime true false = [.take,.useBytes,.release]'),
        ('dateZone',10,'bb11','bb13','lifetime false false = [.take,.useBytes,.release]'),
        ('dateZone',8,'bb12','bb9','date false true = [.localFile,.utc]'),
        ('zone',7,'bb11','bb8','ports false true = [.localFile,.utc]'),
        ('tz',7,'bb11','bb8','common false true = [.localFile,.utc]')))
    # Preserve ownership by the value, call chain and platform checkers.
    return {k:v for k,v in hits.items() if v[1] in ('inputKind','regularInput','dateZone','configBytes')}
