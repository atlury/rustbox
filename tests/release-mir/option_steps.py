"""Project one parser transition at each iterator head and compare direct help and version returns."""
import ast
import re

from compose import require
from flow import edges
from fragments import mir_text
from launch_path import group,project,verify
from primitive_bytes import constant
from values import bodies, instructions


def direct(code):
    return project(code,{2:'invalid',8:'failed',9:'printed'},{4:'info',5:'error',10:'error',12:'finish'},
                   stops={13:'[.compute]'})


def entries(text,messages):
    # Resolve the exported name independently of the compiled usage literal.
    special = dict(dmidecode='dmi',setpriv='drop_privs',zramctl='zram',cal='calendar',ncal='calendar',
                   utmpdump='dump',uuidgen='uuid::generate',uuidparse='uuid::parse',less='pager::run',
                   more='pager::run',uptime='login::uptime',ss='sockets',mountpoint='point',
                   findmnt='findmnt::find',umount='unmount',mkswap='make',lsusb='usb',lspci='pci',
                   pstree='hierarchy',lsof='descriptors',wipefs='wipe',getconf='run_getconf',
                   hostname='run_hostname')
    special['run-parts'] = 'parts'
    table = dict(re.findall(r'^const (\S+::promoted\[\d+\]): (.*?)^}',text,re.S|re.M))
    callers = {s[3:s.index('(')]:b for _,s,b in bodies(text) if '>::info(' in b}
    paths = {}
    for name,message in messages.items():
        symbol = special.get(name,name if name in callers else name+'::run')
        code = instructions(callers[symbol])
        head = ' '.join(code[0])
        require(re.search(r'= (?:parse_)?options\((?:move|copy) _[12],',code[0][-1]) is not None,True)
        # Neither built-in spelling nor its key may be shadowed locally.
        keys = [table[symbol+'::'+k] for k in re.findall(r'::(promoted\[\d+\])',head)]
        require(bool(keys) and '[(u8, &[u8])' in keys[0],True)
        for options in [head,*keys]:
            require(any(token in options for token in ('b"help"','b"version"','63_u8','254_u8','?')),False)
        usage, = re.findall(r'const (b'+mir_text+')',code[4][-2])
        require(ast.literal_eval(usage),message)
        arg = code[4][-2].split()[0]
        require("Options::<'_>::info(" in code[4][-1] and ', move '+arg+')' in code[4][-1],True)
        for pc in (5,10):
            require('_0 = ' in code[pc][-1] and '::from_residual(' in code[pc][-1],True)
        require(code[12][0],'_0 = core::result::Result::<(), alloc::string::String>::Ok(const ());')
        # An early result must survive cleanup without another call or assignment.
        for start in (5,10,12):
            pc, = edges(code[start])
            seen = set()
            while code[pc]!=['return;']:
                op, = code[pc]
                require(pc not in seen and op.startswith(('drop(','goto ')),True)
                seen.add(pc)
                pc, = edges(code[pc])
        paths[symbol] = code
    require(len(paths),68)
    # Prove one common expression only after checking equality on every caller.
    require(len({direct(p) for p in paths.values()}),1)
    return paths['users']


def extract(c):
    opt = c['options']
    info = c['info']
    def key(pc):
        return re.search(r'\[(\d+): bb',opt[pc][-1])[1]
    def number(pc):
        value, = re.findall(r'const (\d+)_usize',' '.join(opt[pc]))
        return value
    def action(pc,tests,marks,ends):
        return project(opt,tests,marks,pc,{i:'[.'+v+']' for i,v in ends.items()})
    # Optional argument slices are both empty on this route.
    return dict(
        direct=direct(c['direct']),
        classify=action(9,{9:'endMarker',13:'dash',16:'starts',20:'stop',23:'longName'},
                        {19:'operand',10:'rest',21:'rest'},{6:'next',129:'finish',24:'long',81:'bundle'}),
        select=action(33,{33:'exact',38:'(!found)',44:'second'},{34:'exactKey',47:'first'},
                      {48:'value',41:'unknown',45:'ambiguous'}),
        long=action(49,{49:'needs',53:'(!(attached || following))',59:0,64:0,69:'attached',
                        75:(f'k = {key(75)}',int(key(75)),0),77:(f'k = {key(77)}',int(key(77)),0)},
                    {54:'save',74:'flag'},{55:'missing',70:'unexpected',129:'finish',6:'next'}),
        short=action(89,{89:'ascii',93:'known',99:0,104:'needs',105:'attached',111:'(!following)',118:0},
                     {94:'flag',106:'tail',108:'take',115:'save'},
                     {96:'bad',86:'again',113:'missing',6:'next'}),
        defaultStep=project(c['defaultValue'],{3:'more',5:'matchesKey'},{},3,
                            {6:'.next',7:'.value',2:'.again'}),
        longMethod=action(59,{59:'hasDefault',64:'optional',65:'attached',69:'attached'},
                          {61:'save',66:'save'},{74:'flag',70:'unexpected'}),
        shortMethod=action(99,{99:'optional',104:0,118:'hasDefault'},
                           {101:'save',119:'save'},{86:'again',6:'next'}),
        offset=number(105),
        kind=project(info,{2:'present',4:('help',63,254)},{},2,{3:'.none',5:'.version',6:'.help'}),
        other=project(info,{2:1,4:0},{},2,{3:'.none',5:'.version',6:'.help'}),
        send=project(info,{9:'denied',16:'failed'},{14:'send'},7,{12:'[.error]',18:'[.error]',17:'[.finish]'}),
        fd=re.search(r'const (\d+)_i32',info[14][-1])[1],
        early=project(c['pathPart'],{13:'invalid',19:'failed',20:'printed',26:'denied'},
                      {15:'info',24:'confine'},12,{16:'[.error]',21:'[.error]',23:'[.finish]',28:'[.error]',27:'[.compute]'}))


def constants(text,sys):
    for i,ty in enumerate(('&[u8; 0]','&[(u8, &[u8]); 0]')):
        require(constant(text,f'options::promoted[{i}]',ty),[['_1 = [];','_0 = &_1;','return;']])
    for i in (1,2):
        require(constant(text,f'parse_options::promoted[{i}]',f'&&[u8; {i}]'),
                [[f'_1 = const b"{"-"*i}";','_0 = &_1;','return;']])
    entries = constant(text,'parse_options::promoted[0]','&[(u8, &[u8]); 2]')
    cast = ' as &[u8] (PointerCoercion(Unsize, Implicit));'
    require(entries,[['_5 = const b"help";','_4 = &(*_5);','_3 = move _4'+cast,'_2 = (const 63_u8, move _3);',
                      '_9 = const b"version";','_8 = &(*_9);','_7 = move _8'+cast,'_6 = (const 254_u8, move _7);',
                      '_1 = [move _2, move _6];','_0 = &_1;','return;']])
    require(constant(text,'<impl at applets/primitives/src/lib.rs:194:1: 194:17>::info::promoted[0]','&[&[u8]; 0]'),
            [['_1 = [];','_0 = &_1;','return;']])
    # The constant evaluator includes a cleanup block. Require the exact
    # successful conversion and immutable byte view.
    body, = re.findall(r'^const VERSION: &\[u8\] = \{\n(.*?)^}',sys,re.S|re.M)
    lines = [l.strip() for l in body.splitlines() if l.strip() and not l.strip().startswith(('let ','Storage'))]
    require(lines,['bb0: {','_3 = const "Rustbox 0.1.0\\n";','_2 = &(*_3);','ConstEvalCounter;',
                   '_1 = core::str::<impl str>::as_bytes(move _2) -> [return: bb1, unwind: bb2];','}',
                   'bb1: {','_0 = &(*_1);','return;','}','bb2 (cleanup): {','resume;','}'])


def validate(arch,files,out,messages):
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn run_path_part(' in p.read_text()]
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    constants(app.read_text(),sys.read_text())
    c,hits = group([app],None,'ConsoleTools',4,__name__,{'options','info','pathPart','defaultValue'}.__contains__)
    hits = {site:(reader,'pathEntry' if name=='pathPart' else name)
            for site,(reader,name) in hits.items()}
    group([app],None,'OptionSteps',6,__name__)
    for pc,expr in ((58,'option_default(copy _5, move _82)'),(60,'::unwrap_or(copy _38, move _84)'),
                    (61,'_87 = (move _88, copy _89)'),(117,'option_default(copy _5, copy _115)'),
                    (119,'_155 = (copy _115, copy _152)')):
        require(expr in ' '.join(c['options'][pc]),True)
    info = c['info']
    require(info[5],['_2 = const rustbox_sys::VERSION;','goto -> bb7;'])
    require(info[6],['goto -> bb7;'])
    require('rustbox_sys::write_fd(const 1_i32, move _2)' in info[14][-1],True)
    c['direct'] = entries(app.read_text(),messages)
    # All five long keys in the largest table have distinct initials.
    # A match must be a nonempty prefix of one of these five names.
    path = c['pathPart']
    def strings(pc):
        return [ast.literal_eval(x) for x in re.findall(r'const (b'+mir_text+')',' '.join(path[pc]))]
    require(strings(0)+strings(1)[:2]+strings(11),[b'zero',b'multiple',b'suffix',b's'])
    require(strings(1)[2:]+strings(9),[b'basename [-z] NAME [SUFFIX]\nbasename [-az] [-s SUFFIX] NAME...\n',
                                     b'dirname [-z] NAME...\n'])
    keys = [int(k) for pc in (0,1) for k in re.findall(r'const (\d+)_u8',' '.join(path[pc]))]
    require(keys,[122,97,115])
    # All table matches must occur in this finite set. Require the
    # independent abbreviation sets for each key and reject collisions.
    for base in (True,False):
        table = list(zip(strings(0)+strings(1)[:2],keys))[:3 if base else 1]+[(b'help',63),(b'version',254)]
        prefixes = [(word[:i],key) for word,key in table for i in range(1,len(word)+1)]
        require(len(dict(prefixes)),len(prefixes))
        require(len(prefixes),29 if base else 15)
        for prefix,key in prefixes:
            require([k for word,k in table if word.startswith(prefix)],[key])
    verify(arch,out,'OptionSteps',c,hits,extract,'options',(
        ('direct',8,'1: bb10','1: bb9','entry false true true = [.info,.error]'),
        ('direct',9,'bb12','bb13','entry false false true = [.info,.finish]'),
        ('options',9,'0: bb12','0: bb10','classify false true true false false = [.operand,.next]'),
        ('options',20,'0: bb125','0: bb21','classify false false false false false = [.operand,.next]'),
        ('options',44,'0: bb47','0: bb45','select false true false = [.first,.value]'),
        ('options',49,'0: bb58','0: bb50','longStep 122 false false false = [.flag,.next]'),
        ('options',69,'0: bb72','0: bb70','longStep 63 false false true = [.flag,.finish]'),
        ('options',77,'254:','255:','longStep 254 false false false = [.flag,.finish]'),
        ('options',93,'0: bb95','0: bb94','shortStep true false false false false = [.bad]'),
        ('options',105,'0: bb108','0: bb106','shortStep true true true false false = [.flag,.take,.missing]'),
        ('options',(105,1),'2_usize','1_usize','position 1 = 3'),
        ('defaultValue',3,'bb6','bb5','defaultStep false true = .next'),
        ('defaultValue',5,'bb7','bb8','defaultStep true true = .value'),
        ('defaultValue',5,'bb8','bb7','defaultStep true false = .again'),
        ('options',59,'bb60','bb63','longMethod true false false = [.save,.flag]'),
        ('options',64,'bb65','bb68','longMethod false true true = [.save,.flag]'),
        ('options',65,'bb73','bb66','longMethod false true false = [.flag]'),
        ('options',99,'bb100','bb103','shortMethod false true = [.save,.next]'),
        ('options',118,'bb119','bb121','shortMethod true false = [.save,.again]'),
        ('info',4,'63: bb6','63: bb5','kind true true = .help'),
        ('info',4,'254: bb5','254: bb6','kind true false = .version'),
        ('info',14,'1_i32','2_i32','descriptor = 1'),
        ('info',16,'1: bb18','1: bb17','report false true = [.send,.error]'),
        ('pathPart',20,'0: bb24','0: bb23','early false false false false = [.info,.confine,.compute]'),
        ('pathPart',19,'1: bb21','1: bb20','early false true true false = [.info,.error]'),
    ))
