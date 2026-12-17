"""Project the no-argument option parser, command decisions and port writes."""
import re
from compose import require
from launch_path import group, project, verify
from primitive_bytes import constant


def extract(c):
    g = c['getopt']
    def scan(pc,tests,events,ends):
        return project(g,tests,events,pc,{k:'[.'+v+']' for k,v in ends.items()})
    def number(block,kind):
        n, = re.findall(r'const (\d+)_'+kind,' '.join(block))
        return n
    result = dict(
        arg=scan(10,{10:'marker',18:'dash',21:'single',23:'posix',30:0,36:'longName'},
                 {11:'advance',33:'operand',34:'advance'},{12:'tail',24:'tail',7:'again',37:'long',120:'short'}),
        prefix=scan(53,{53:'more',55:'exact',59:'ambiguous',61:'found'},
                    {56:'choose',57:'remember'},{52:'again',60:'ambiguous',83:'invalid',84:'selected'}),
        option=scan(85,{85:0,89:'attached',97:('help',4294967166,0),99:('version',4294967165,0)},
                    {98:'help',101:'version',102:'flag',119:'advance'},{90:'invalid',100:'done',103:'done',7:'again'}),
        bundle=scan(121,{121:'more',124:'candidate',127:'matchKey',131:0,139:0},
                    {142:'flag',143:'advance',169:'advance'},{132:'invalid',166:'short',130:'search',7:'again'}),
        increments='['+', '.join(number(g[i],'usize') for i in (11,15,27,34,119,130,143,169))+']',
        parse=project(c['parse'],{2:'failed'},{6:'stderr',7:'error',5:'ok'}),
        send=project(c['send'],{1:'failed'},{0:'stdout',4:'stderr',5:'error',6:'ok'}),
        emit=project(c['emit'],{1:'failed'},{3:'error',4:'ok'}),
        diagnose=project(c['diagnose'],{},{0:'stderr'}),
        separator=number(c['equalsByte'][0],'u8'),
        prefixMatch=project(c['startsWith'],{1:'empty'},{},stops={2:'false',4:'isMatch'}),
        nameSlot=re.search(r'_2\.(\d+):',c['nameField'][0][0])[1],
        lookup=project(c['lookupUid'],{},{0:'lookup',1:'name'}),
        standard=project(c['standardScan'],{},{0:'permute'}),
    )
    for name in ('link','unlink','arch','whoami'):
        code = c[name+'Info']
        result[name] = project(code,{3:'failed',11:'present',12:('help',1,2)},
                {7:'stderr',8:'error',15:'version',16:'help',18:'stdout',21:'stdout'},
                stops={13:'[.operands]'})
    a,w,u = (c[n+'Info'] for n in ('arch','whoami','uname'))
    result.update(
        archRead=project(a,{24:'extra',31:'failed'},{27:'stderr',29:'error',30:'kernel',
                   36:'line',38:'stdout',43:'stderr',45:'error'},13),
        machine=re.search(r'&_?\(_43\.(\d+):',a[35][1])[1],
        whoRead=project(w,{24:'extra',32:'failed',35:'found'},{27:'stderr',29:'error',30:'uid',
                        31:'read',34:'lookup',37:'line',39:'stdout',51:'stderr',53:'error'},13),
        uname=project(u,{2:'failed',8:'present',9:('help',1,2)},
                      {4:'error',12:'version',13:'help',15:'stdout',18:'stdout'},stops={10:'[.operands]'}),
        flags=project(u,{9:0,11:('lower',97,0),24:'found'},{21:'all',26:'select'},9,{7:'[.again]'}),
        upper=project(u,{9:0,11:65},{21:'all',26:'select'},9,{7:'[.again]'}),
        label=number(u[22],'u8'),
        unameRead=project(u,{30:'extra',37:'anyFlag',42:'needed',44:'failed'},
                       {33:'stderr',35:'error',39:'defaultKey',43:'kernel',48:'stderr',50:'error'},
                       10,{52:'[.render]'}),
        fields=project(u,{65:'wanted',67:'allFields',69:'missing',73:'labelled',79:'printed'},
                     {72:'value',74:'label',75:'colon',76:'text',77:'lf',80:'space',82:'text'},65,{63:'[.again]'}),
        finish=project(u,{86:'labelled'},{87:'lf',90:'stdout'},66),
        separators='['+', '.join(number(u[i],'u8') for i in (77,80,87))+']')
    return result


def constants(core,ports):
    require(constant(core,'parse_standard_options_scan_all::promoted[0]',"&[OptSpec<'_>; 0]"),
            [['_1 = [];','_0 = &_1;','return;']])
    for i,(ty,val) in enumerate([('&GetoptMode','GetoptMode::ReturnInOrder'),
            ("&[OptSpec<'_>; 2]",'const getopt::STANDARD_OPTIONS'),('&&[u8; 1]','const b"-"'),
            ('&&[u8; 2]','const b"--"'),('&GetoptMode','GetoptMode::StopAtFirstNonOpt')]):
        require(constant(core,f'parse_getopt_long::promoted[{i}]',ty),
                [['_1 = '+val+';','_0 = &_1;','return;']])
    require(re.findall(r'^const (HELP|VERSION)_VAL: i32 = const (-?\d+)_i32;',core,re.M),
            [('HELP','-130'),('VERSION','-131')])
    def table(text,key):
        body, = re.findall(r'^const '+key+r': .*? = \{\n(.*?)^}',text,re.M|re.S)
        return body
    info = table(core,'STANDARD_OPTIONS')
    require(re.findall(r'const "([^"]+)"',info),['help','version'])
    require(re.findall(r'::long_flag\(move _\d+, const getopt::(\w+)\)',info),['HELP_VAL','VERSION_VAL'])
    require(ports.count('const FIELD_KEYS: &[u8; 8] = const b"snrvmpio";'),1)
    fields = table(ports,'UNAME_SPECS')
    require(re.findall(r'const "([^"]+)"',fields),
            'all all-labeled kernel-name sysname nodename kernel-release release kernel-version machine processor hardware-platform operating-system'.split())
    require([int(n) for n in re.findall(r'const (\d+)_u8',fields)],list(b'aAssnrrvmpio'))
    require([i for i,kind in enumerate(re.findall(r'::(long_flag|flag)\(',fields)) if kind=='long_flag'],[3,6])


def validate(arch,files,out):
    ports, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn unlink::run(' in p.read_text()]
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    constants(core.read_text(),ports.read_text())
    paths = [ports,core]
    c,hits = group(paths,None,'StandardPath',9,__name__)
    for title,names in [('Listings',['link']),('Utilities',['unlink']),('Operands',['arch','uname','whoami']),
                        ('CoreTools',['getopt'])]:
        code,other = group(paths,None if title=='CoreTools' else arch,title,len(names),__name__,names.__contains__)
        suffix = '' if title=='CoreTools' else 'Info'
        c.update((n+suffix,v) for n,v in code.items())
        hits.update((k,(reader,n+suffix)) for k,(reader,n) in other.items())
    verify(arch,out,'StandardPath',c,hits,extract,'standardScan',(
        ('equalsByte',(0,1),'61_u8','58_u8','separator = 61'),
        ('startsWith',1,'bb3','bb2','prefixMatch false true = true'),
        ('nameField',(0,0),'_2.0','_2.1','nameSlot = 0'),
        ('getopt',23,'bb29','bb24','arg false false false false false = [.operand,.advance,.again]'),
        ('getopt',55,'bb56','bb57','prefixStep true true true true = [.choose,.selected]'),
        ('getopt',89,'bb90','bb97','optionStep true true false = [.invalid]'),
        ('getopt',127,'bb128','bb130','bundle true true true = [.flag,.advance,.short]'),
        ('getopt',(143,0),'1_usize','0_usize','increments = [1,1,1,1,1,1,1,1]'),
        ('parse',2,'bb4','bb5','parsed true = [.stderr,.error]'),
        ('send',1,'bb2','bb6','sent true = [.stdout,.stderr,.error]'),
        ('emit',1,'bb3','bb4','emitted true = [.error]'),
        ('linkInfo',12,'bb16','bb15','linkEntry false true true = [.help,.stdout]'),
        ('unlinkInfo',3,'bb5','bb6','unlinkEntry true false false = [.stderr,.error]'),
        ('archInfo',31,'bb32','bb33','architecture false true = [.kernel,.stderr,.error]'),
        ('archInfo',(35,1),'_43.4','_43.3','machine = 4'),
        ('whoamiInfo',35,'bb41','bb36','account false false false = [.uid,.read,.lookup,.stderr,.error]'),
        ('unameInfo',37,'bb39','bb38','kernelRead false false true false = [.defaultKey,.kernel,.render]'),
        ('unameInfo',69,'bb70','bb71','field true true true false false = [.again]'),
        ('unameInfo',(22,1),'65_u8','97_u8','labelKey = 65'),
        ('unameInfo',86,'bb87','bb89','finish false = [.lf,.stdout]'),
    ))
