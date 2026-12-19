"""Recover getconf selectors and kernel, limit and output decisions from release MIR."""
import re
from compose import require
from graph_group import check_layouts
from launch_path import group, project, verify
from values import bodies, instructions


def selectors(p):
    # Partition all byte strings by the length and byte tests actually
    # executed. Every accepting leaf must specify a unique complete name.
    found = {}
    def visit(pc,n,slots):
        if pc in (112,232):
            require(pc,112 if n==1 else 232)
            return
        block = ' '.join(p[pc])
        if pc in (66,67,68,69) or block.startswith('_68 = const '):
            require(all(len(s)==1 for s in slots),True)
            name = bytes(next(iter(s)) for s in slots).decode('ascii')
            require((n,name) in found,False)
            if pc in (66,67,68,69):
                result = {66:'memory',67:'cpu',68:'long',69:'path'}[pc]
            else:
                key, = re.findall(r'_68 = const (\d+)_i32;',block)
                require(block.endswith('goto -> bb231;' if n==1 else 'goto -> bb266;'),True)
                result = int(key)
            found[n,name] = result
            return
        require(f'(*_1)[0 of {n}]' in block,True)
        cases = {int(k):int(v) for k,v in re.findall(r'(\d+): bb(\d+)',block)}
        other, = re.findall(r'otherwise: bb(\d+)',block)
        if 'PtrMetadata' in block:
            require(max(cases)<=17,True)
            visit(cases.get(len(slots),int(other)),n,slots)
            return
        index,width = map(int,re.search(r'\[(\d+) of (\d+)\]\) ->',block).groups())
        require(len(slots),width)
        for v in slots[index]&cases.keys():
            visit(cases[v],n,slots[:index]+[{v}]+slots[index+1:])
        rest = slots[index]-cases.keys()
        if rest:
            visit(int(other),n,slots[:index]+[rest]+slots[index+1:])

    require(p[0][-1],'switchInt(copy _8) -> [1: bb2, otherwise: bb64];')
    require(p[64][-1],'switchInt(copy _8) -> [2: bb65, otherwise: bb1];')
    for size in range(19):  # 18 represents every length above 17
        for n,entry in ((1,2),(2,65)):
            visit(entry,n,[set(range(256))]*size)
    system = dict(PATH='path',LONG_BIT='long',_NPROCESSORS_ONLN='cpu',_NPROCESSORS_CONF='cpu',
                  _PHYS_PAGES='memory',_AVPHYS_PAGES='memory',PAGE_SIZE=30,PAGESIZE=30,
                  _POSIX_VERSION=29,ARG_MAX=0,CHILD_MAX=1,CLK_TCK=2,NGROUPS_MAX=3,
                  OPEN_MAX=4,STREAM_MAX=5,TZNAME_MAX=6,LOGIN_NAME_MAX=71)
    paths = dict(LINK_MAX=0,NAME_MAX=3,PATH_MAX=4,PIPE_BUF=5)
    require(found,{(i,k):v for i,table in enumerate((system,paths),1) for k,v in table.items()})


def extract(c):
    p,g,a = c['config'],c['caller'],c['affinity']
    def contains(code,checks):
        for pc,fragment in checks.items():
            require(fragment in ' '.join(code[pc]),True)
    contains(p,{66:'zeroed::<sysinfo>',67:'affinity(const 0_i32)',71:'confstr(const 0_i32, move _11, const 256_usize)',
                73:'Gt(copy _10, const 256_usize)',76:'Sub(copy _10, const 1_usize)',85:'::from_residual(',
                88:'::next(',90:'::count_ones(move _35)',92:'_24 = Add(copy _24, move _36)',
                95:'sysinfo(move _42)',97:'failure(const "getconf")',99:'sysconf(const 30_i32)',
                100:'Le(copy _44, const 0_i64)',103:'::eq(move _39, const primitives::configuration::promoted[0])',
                107:'<u128 as From<u64>>',108:'_40.12: u32',109:'Mul(move _50, move _51)',110:'Div(copy _49, move _56)',
                266:'pin_file(move _294)',269:'Option::<Fd>::Some(copy _74)',276:'(*_85) = const 0_i32',
                277:'fpathconf(move _88, move _68)',279:'sysconf(move _68)',280:'Ge(move _90, const 0_i64)',
                283:'errno()',285:'"undefined"',287:'failure(const "getconf")',290:'drop(_2)'})
    contains(a,{0:'const 16_usize',8:'const 131072_usize',10:'Mul(move _15, const 2_usize)',13:'checked(move _6)'})
    contains(c['checked'],{0:'Lt(copy _1, const 0_i64)',1:'failure(const "process policy")',
                           2:'::Err(move _3)',3:'::Ok(move _4)'})
    contains(c['pinFile'],{9:'open64(move _10, const 2621440_i32)'})
    contains(g,{0:'options(move _2, move _6, const false, move _7)',4:'::info(',14:'configuration(move _21)',
                17:'confine(move _29)',25:'::as_bytes(move _36)',26:'write_fd(const 1_i32, move _35)',
                29:r'const b"\n"',**{i:'::from_residual(' for i in (5,10,18,23,30)}})
    require('_0 = rustbox_sys::write_fd(const 1_i32, move _39)' in g[29][-1],True)
    fields = {98:'[.error]',102:'[.error]'}
    for pc in (105,106):
        field, = re.findall(r'_47 = copy \(_40\.(\d+): u64\);',p[pc][0])
        fields[pc] = {'2':'[.total]','3':'[.free]'}[field]
    return dict(
        checked=project(c['checked'],{0:'negative'},{},0,{2:'true',3:'false'}),
        query=project(g,{2:'bad',8:'failed',9:'printed',16:'missing',21:'denied',28:'broken'},
                      {0:'parse',4:'info',14:'query',17:'confine',26:'value'},
                      stops={5:'[.error]',10:'[.error]',12:'[.done]',18:'[.error]',23:'[.error]',
                             30:'[.error]',29:'[.newline,.forward]'}),
        path=project(p,{72:('empty',0,1),73:'large'},{71:'path'},69,{75:'[.error]',76:'[.prefix]'}),
        memory=project(p,{96:'failed',100:'invalid',104:'total'},{95:'memory',99:'size'},66,fields),
        affinity=project(a,{5:'failed',7:('small',22,5),8:'room',15:'failed'},{4:'mask'},4,
                         {11:'[.retry]',17:'[.count]',18:'[.error]'}),
        cpu=project(p,{82:'failed',89:'more'},{67:'cpu'},67,{85:'[.error]',90:'[.add]',91:'[.done]'}),
        pin=project(p,{267:'failed',276:1},{266:'pin',276:'clear'},266,{273:'[.error]',277:'[.file]',279:'[.system]'}),
        limit=project(p,{276:'file',280:'valid',284:'failed'},{276:'clear',277:'file',279:'system',283:'errno'},
                      275,{282:'[.value]',286:'[.undefined]',288:'[.error]'}))


def validate(arch,files,out):
    check_layouts(arch,out,('libc',),{'sysinfo':'named uptime loads totalram freeram sharedram bufferram totalswap freeswap procs pad totalhigh freehigh mem_unit reserved'})
    c,_ = group(files,arch,'Platform',2,__name__,{'config','pinFile'}.__contains__)
    more,_ = group(files,arch,'SystemCalls',1,__name__,{'affinity'}.__contains__)
    c.update(more)
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    text = sys.read_text()
    c['checked'], = [instructions(b) for _,sig,b in bodies(text) if sig.startswith('fn checked(_1: i64)')]
    require('const configuration::promoted[0]: &&[u8; 11]' in text and
            '_1 = const b"_PHYS_PAGES";' in text.split('const configuration::promoted[0]:')[1].split('\n}')[0],True)
    require(('syscall(const %s_i64,' % (123 if arch=='aarch64' else 204)) in c['affinity'][4][-1],True)
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn run_getconf(' in p.read_text()]
    c['caller'], = [instructions(b) for _,sig,b in bodies(app.read_text()) if sig.startswith('fn run_getconf(')]
    selectors(c['config'])
    verify(arch,out,'GetconfPath',c,{},extract,'caller',[
        ('config',96,'bb97','bb99','memory true false true = [.memory,.error]'),
        ('config',100,'bb101','bb103','memory false true false = [.memory,.size,.error]'),
        ('config',104,'bb105','bb106','memory false false true = [.memory,.size,.total]'),
        ('config',(106,0),'_40.3','_40.2','memory false false false = [.memory,.size,.free]'),
        ('checked',0,'bb1','bb3','checked true = true'),
        ('config',82,'bb85','bb84','cpu true false = [.cpu,.error]'),
        ('affinity',7,'22:','5:','affinity true true true = [.mask,.retry]'),
        ('affinity',8,'bb13','bb9','affinity true true false = [.mask,.error]'),
        ('config',72,'bb74','bb73','path true false = [.path,.error]'),
        ('config',73,'bb74','bb76','path false true = [.path,.error]'),
        ('config',267,'bb268','bb269','pin true = [.pin,.error]'),
        ('config',276,'bb277','bb279','pin false = [.pin,.clear,.file]'),
        ('config',280,'bb283','bb281','limit false false true = [.clear,.system,.errno,.error]'),
        ('config',284,'bb287','bb285','limit true false true = [.clear,.file,.errno,.error]'),
        ('caller',16,'bb18','bb17','query false false false true false false = [.parse,.info,.query,.error]'),
        ('caller',21,'bb23','bb22','query false false false false true false = [.parse,.info,.query,.confine,.error]'),
        ('caller',28,'bb30','bb29','query false false false false false true = [.parse,.info,.query,.confine,.value,.error]')])
    return {}
