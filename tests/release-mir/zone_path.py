"""Which implicit configuration inputs can reach a readable open?"""
import re
from compose import require
from launch_path import group, project, verify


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
    return dict(stdLimit=limit('posix',9),dstLimit=limit('posix',26),ruleLimit=limit('slash',4),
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
    code,hits = group(files,None,'ZonePath',8,__name__)
    rooted,links = group(files,arch,'Platform',1,__name__,{'rootedReader'}.__contains__)
    code.update(rooted)
    hits.update(links)
    clock,_ = group(files,None,'TimeTools',3,__name__,{'hms','posix','slash'}.__contains__)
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
