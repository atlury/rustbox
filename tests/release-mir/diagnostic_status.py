"""Project release decisions when a diagnostic cannot be delivered."""
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    def render(s):
        return re.sub(r'\.status(\d+)', r'(.status \1)',s)

    def trace(name,entry,sites,stop,tests=None):
        g = c[name]
        labels = {}
        for pc in sites:
            dest,fd = re.search(r'(_\d+) = rustbox_sys::write_fd\(const ([12])_i32',g[pc][-1]).groups()
            target = int(re.search(r'return: bb(\d+)',g[pc][-1])[1])
            require(g[target][0].startswith('drop('+dest+')'),True)
            labels[pc] = 'diag' if fd=='2' else 'stdout'
        if type(stop)==int:
            code = re.search(r'exit\(const (\d+)_i32',g[stop][-1])[1]
            stop = {stop:'[.status '+code+']'}
        if tests:
            for branch in tests:
                for pc in (branch+1,branch+2):
                    code = re.search(r'const (\d+)_i32',g[pc][0])[1]
                    labels[pc] = 'status'+code
        return render(project(g,tests or {},labels,entry,stop))

    require(c['process'][231][1],'_133 = copy _83;')
    require(c['process'][232][1].endswith('::Err(move _134);'),True)
    require(c['process'][237][0].endswith('exit(move _83) -> unwind unreachable;'),True)
    b = c['boolRun']
    events = {7:'help',17:'version',12:'status1',21:'status1'}
    for pc in (1,2):
        events[pc] = 'status'+re.fullmatch(r'_0 = const (\d+)_i32;',b[pc][0])[1]
    for pc in (9,19):
        require('write_stdout_checked' in b[pc][-1] and 'const 1_i32' in b[pc][-1],True)
    boolean = project(b,{0:'truth',3:'one',6:'help',16:'version',10:'failed',20:'failed'},events)
    return dict(boolean=render(boolean),
        runSort=trace('runSort',5,[5,7],9), identify=trace('identify',10,[10],12),
        rows=trace('rows',26,[26],{24:'[.next]'}),
        mount=trace('mount',301,[301],{282:'[.next]'}),
        unmount=trace('unmount',142,[142],{126:'[.next]'}),
        execute=trace('execute',16,[16],{22:'[]'},{19:('missing',2,0)}),
        process=trace('process',201,[201],{208:'[]'},{204:('missing',2,0)}),
        timing=project(c['process'],{230:'failed',231:('zero',0,1)},{229:'diag'},229,
                       {232:'[.failed]',218:'[.next]'}))


def validate(arch,files,out):
    paths = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn users(' in p.read_text()]
    c,hits = {},{}
    for title,names in [('SystemTools','execute process'),('OrderTools','runSort'),
                        ('TextStreams','rows'),('Volumes','mount unmount identify'),('Operands','boolRun')]:
        names = names.split()
        code,found = group(paths,None if title=='OrderTools' else arch,title,len(names),__name__,names.__contains__)
        c.update(code)
        hits.update(found)
    verify(arch,out,'DiagnosticStatus',c,hits,extract,'runSort',(
        ('runSort',9,'2_i32','1_i32','sorting = [.diag,.diag,.status 2]'),
        ('identify',12,'8_i32','1_i32','probing = [.diag,.status 8]'),
        ('rows',26,'2_i32','1_i32','report = [.diag,.next]'),
        ('mount',301,'2_i32','1_i32','mounting = [.diag,.next]'),
        ('unmount',142,'2_i32','1_i32','unmounting = [.diag,.next]'),
        ('execute',(20,0),'127_i32','1_i32','launch true = [.diag,.status 127]'),
        ('process',231,'0: bb232','0: bb233','timing true true = [.diag,.failed]'),
        ('boolRun',(1,0),'0_i32','1_i32','boolean true false false false false = [.status 0]'),
    ))
