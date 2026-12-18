"""Which implicit configuration inputs can reach a readable open?"""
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
    # The environment value and the loaded file bytes have independent lifetimes.
    date = c['dateZone']
    require(date[3][0],'_11 = &(*_1);')
    require('{ sys: copy _11 }' in date[3][1],True)
    for take,release,owner in ((2,4,'_6'),(9,11,'_17')):
        require(date[take][0].startswith(owner+' = move ') and ' = &'+owner+';' in ' '.join(date[take]),True)
        require(date[release][-1].startswith('drop('+owner+')'),True)
    return dict(config=mode('configReader'),stream=mode('streamReader'),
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
account_sites = (('pinky',35),('pinky',112),('who',81),('who',87),
                 ('colon',2),('chown',63),('chown',65),('install',124),('install',138),
                 ('list',466),('list',475),('chroot',72),('chroot',74))


def validate(arch,files,out):
    files = [p for p in files if p.name.startswith('rustbox_sys-') or
             p.name.startswith('rustbox_primitives-') and 'fn load_current_tz(' in p.read_text()]
    code,hits = group(files,None,'ZonePath',6,__name__)
    for title,name in [('FileBindings','timezone'),('TextStreams','tz'),('Volumes','zone'),('TimeTools','localeLoad')]:
        bodies,_ = group(files,None,title,1,__name__,{name}.__contains__)
        code.update(bodies)
    for title,names in [('ConsoleTools',{'who','pinky'}),('FileOps',{'colon','chown','install'}),
                        ('Listings',{'list'}),('Utilities',{'chroot'})]:
        group_arch = arch if title=='FileOps' else None
        callers,_ = group(files,group_arch,title,len(names),__name__,names.__contains__)
        code.update(callers)
    verify(arch,out,'ZonePath',code,hits,extract,'regularInput',(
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
    # The value checker owns both constant-argument delegates.
    return {k:v for k,v in hits.items() if v[1] not in ('streamReader','configReader')}
