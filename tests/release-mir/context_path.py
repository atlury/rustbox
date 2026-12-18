"""Release control flow for process directory and input terminal observations."""
import ast, re
from values import bodies, instructions
from compose import require
from launch_path import group, project, verify


def extract(c):
    p,l,d,w,t,s,n = (c[k] for k in ('pwd','logical','dot','cwd','tty','confine','terminal'))

    def num(block,kind):
        value, = re.findall(r'const (\d+)_'+kind,' '.join(block))
        return value

    def numbers(code,pcs):
        return '['+','.join(num(code[i],'i32') for i in pcs)+']'

    def changes(code,pc):
        value, = re.findall(r'= const (true|false);',' '.join(code[pc]))
        return value

    def pathEvent(tag,value=0):
        return project(p,{11:'more',12:tag,16:value,18:value},
                       {14:'version',15:'help',22:'send',25:'send',17:'useL',19:'useP'},
                       11,{10:'[.again]',13:'[.run]'})

    def ttyEvent(tag):
        return project(t,{8:'more',9:tag,11:115},
                       {12:'version',13:'help',15:'send',18:'send',20:'silent'},
                       8,{7:'[.again]',10:'[.run]'})

    require('const Permute, copy _6' in p[2][-1],True)
    require('const Permute,' in t[1][-1],True)
    require(p[1][-1].startswith('_6 = is_posixly_correct('),True)
    require((l[0][0].split(' as ')[0],l[7][0].split(' as ')[0]),('_5 = const b"PWD"','_11 = const b"/"'))
    for pc in (16,20):
        require('const true)' in l[pc][-1],True)
    # Decode both stat comparisons from the target-specific destructuring.
    slots = {}
    for pc in (20,26):
        for local,field in re.findall(r'(_\d+) = copy \(.*?::stat\)\.(\d+): u64\);',' '.join(l[pc])):
            slots[local]=field
    fields=[]
    for pc in (26,29):
        pair, = re.findall(r' = Eq\(copy (_\d+), copy (_\d+)\);',' '.join(l[pc]))
        fields.extend(slots[v] for v in pair)
    require(d[11][-1].split('promoted[')[1][0],'1')
    require(d[14][-1].split('promoted[')[1][0],'0')
    require(n[8][0].endswith('::Err(copy _2);'),True)
    probe,err,window = (c[k] for k in ('probeStdin','probeError','window'))
    require('::window(' in probe[0][-1],True)
    require('::fd(' in window[1][-1],True)
    require('ioctl(move _5, const 21523_i32' in window[2][-1],True)
    require('errno()' in window[4][-1],True)
    require('::Err(move _7)' in window[5][0],True)
    require('::Err(copy _3)' in probe[4][1],True)
    require('::Ok(const false)' in probe[5][0] and '::Ok(const true)' in probe[6][0],True)
    require('::probe_stdin()' in s[51][-1],True)
    require(s[55][0],'(_2.16: [bool; 3])[0 of 1] = const true;')
    require('::Err(copy _68)' in s[54][1] and '= move _69;' in s[58][0],True)
    require('::Some(copy _3)' in err[5][1],True)
    require('::stdin_probe_error(' in t[30][-1],True)
    require('standard input' in t[33][0] and 'emit_stderr(' in t[35][-1],True)
    require(t[62][0],'_0 = copy ((_70 as Err).0: i32);')
    require(t[4][0],'_0 = copy ((_7 as Err).0: i32);')
    return dict(
        pStart=project(p,{3:'bad'},{1:'posix',2:'parse',7:'diag',8:'fail'},stops={10:'[.next]'}),
        pHelp=pathEvent(1),pVersion=pathEvent(2),useL=pathEvent(0,76),useP=pathEvent(0,80),
        lFlag=changes(p,17),pFlag=changes(p,19),
        path=project(p,{28:'empty',35:'logical',37:'found',40:'bad',48:'bad'},
            {32:'warn',36:'lookup',39:'cwd',47:'cwd',44:'diag',52:'diag',46:'fail',54:'fail',
             55:'line',57:'send'},13),
        pStatus=numbers(p,(8,22,25,46,54,57)),lf=num(p[55],'u8'),
        lookup=project(l,{2:'missing',8:'absolute',12:'dot',19:'badPath',25:'badHere',26:'dev',29:'ino'},
            {0:'env',7:'root',11:'check',16:'statPath',20:'statHere',30:'keep',5:'skip',
             14:'skip',21:'skip',27:'skip',31:'skip'}),
        fields='['+','.join(fields)+']',
        dot=project(d,{1:'more',3:('slash',47,0),5:('dot',46,0),9:'end2',12:'slash2',
                       15:'dot2',18:'more3',19:'slash3'},
                    {},1,{22:'[.stop]',29:'[.done]',28:'[.again]'}),
        offsets='['+','.join(num(d[pc],'usize') for pc in (1,4,6,16,28))+']',
        slash=num(d[19],'u8'),hit=changes(d,22),miss=changes(d,29),
        size=num(w[0],'usize'),mul=num(w[12],'usize'),cut=num(w[6],'usize'),
        overflow=num(w[13],'i32'),
        current=project(w,{5:'ok',9:('range',34,0),15:'overflow'},
                        {4:'cwd',6:'trim',7:'done',8:'errno',10:'fail',12:'double',17:'resize',18:'fail'},
                        3,{2:'[.again]'}),
        window=project(window,{3:'failed'},{2:'probe',4:'errno',5:'fail',6:'done'}),
        probe=project(probe,{1:'failed',3:('notty',25,5)},{4:'fail',5:'no',6:'done'}),
        pending=project(err,{0:'missing',2:'present',4:('notty',25,5)},{5:'errno'}),
        prepare=project(s,{50:'terminal',52:'failed',53:'isatty',61:'bad',67:1,70:'bad'},
                        {51:'probe',55:'name',57:'save',58:'errno',59:'restrict',68:'metadata',71:'save'},
                        50,{62:'[.done]',63:'[.fail]',72:'[.fail]',107:'[.done]'}),
        terminal=project(n,{3:('ok',0,1)},{2:'name',4:'nul',5:'copy',6:'check',8:'fail'}),
        fd='['+','.join(num(b,'i32') for b in (c['descriptor'][1],n[2],t[40],t[47]))+']',
        capacity=num(n[2],'usize'),
        tStart=project(t,{2:'bad'},{1:'parse',4:'fail'},stops={7:'[.next]'}),
        tHelp=ttyEvent(1),tVersion=ttyEvent(2),silent=ttyEvent(0),
        silentFlag=changes(t,20),initial=changes(t,5),
        tty=project(t,{24:'extra',31:'failed',32:'silent',39:'silent',42:'isatty',46:'missing',54:'isatty',61:'io'},
            {27:'diag',29:'usage',35:'diag',38:'fail',40:'probe',41:'lookup',43:'done',44:'no',47:'probe',
             49:'line',51:'send',57:'diag',59:'fail',60:'text send',62:'fail',63:'no'},10),
        negative=str(list(ast.literal_eval(t[60][0].split("const ")[1].split(" as ")[0]))),
        tStatus=numbers(t,(1,15,18,29,38,43,44,51,59,60,63)))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn tty::run(' in p.read_text()]
    c,hits = group([port],arch,'Utilities',4,__name__,{'pwd','logical','dot','tty'}.__contains__)
    for title,keys in [('Platform',{'confine','terminal','probeStdin','probeError','window'}),('SystemCalls',{'cwd'})]:
        code,more = group(files,arch,title,len(keys),__name__,keys.__contains__)
        c.update(code)
        hits.update(more)
    require('const '+('17' if arch=='aarch64' else '79')+'_i64' in c['cwd'][4][-1],True)
    sys, = [p for p in files if p.name.startswith('rustbox_sys-')]
    text = sys.read_text()
    require('::probe_stdin::promoted[0]' in c['probeStdin'][0][-1],True)
    literal = text.split('::probe_stdin::promoted[0]:')[1].split('\n}',1)[0]
    require('Option::<Fd>::None;' in literal and '_1 = Terminal(move _2);' in literal,True)
    c['descriptor'], = [instructions(b) for _,sig,b in bodies(text)
                        if sig.startswith('fn terminal::') and '::fd(_1: &Terminal)' in sig]
    require('::map_or::' in c['descriptor'][1][-1],True)
    verify(arch,out,'ContextPath',c,hits,extract,'pwd',changes)
    return hits


changes = (
    ('pwd',3,'bb5','bb6','pStart true = [.posix,.parse,.diag,.fail]'),
    ('pwd',12,'bb15','bb14','pHelp true = [.help,.send]'),
    ('pwd',12,'bb14','bb15','pVersion true = [.version,.send]'),
    ('pwd',16,'bb17','bb18','useL true = [.useL,.again]'),
    ('pwd',18,'bb19','bb20','useP true = [.useP,.again]'),
    ('pwd',(17,1),'true','false','lFlag = true'),
    ('pwd',(19,1),'false','true','pFlag = false'),
    ('pwd',28,'bb30','bb29','path false false false false = [.warn,.cwd,.line,.send]'),
    ('pwd',35,'bb47','bb36','path true false true false = [.cwd,.line,.send]'),
    ('pwd',37,'bb39','bb38','path true true false false = [.lookup,.cwd,.line,.send]'),
    ('pwd',40,'bb41','bb42','path true true false true = [.lookup,.cwd,.diag,.fail]'),
    ('pwd',48,'bb49','bb50','path true false false true = [.cwd,.diag,.fail]'),
    ('pwd',55,'10_u8','0_u8','lf = 10'),
    ('pwd',57,'1_i32','0_i32','pStatus = [1,1,1,1,1,1]'),
    ('logical',2,'bb5','bb4','lookup true false false false false true true = [.env,.skip]'),
    ('logical',8,'bb10','bb9','lookup false false false false false true true = [.env,.root,.skip]'),
    ('logical',12,'bb13','bb15','lookup false true true false false true true = [.env,.root,.check,.skip]'),
    ('logical',19,'bb21','bb20','lookup false true false true false true true = [.env,.root,.check,.statPath,.skip]'),
    ('logical',25,'bb27','bb26','lookup false true false false true true true = [.env,.root,.check,.statPath,.statHere,.skip]'),
    ('logical',26,'bb31','bb29','lookup false true false false false false true = [.env,.root,.check,.statPath,.statHere,.skip]'),
    ('logical',29,'bb31','bb30','lookup false true false false false true false = [.env,.root,.check,.statPath,.statHere,.skip]'),
    ('logical',(29,0),'_30','_29','fields = [0,0,1,1]'),
    ('dot',3,'47:','48:','scan true true true true false false false false = [.stop]'),
    ('dot',5,'46:','48:','scan true true true false true false false false = [.stop]'),
    ('dot',15,'bb16','bb24','scan true true true false false true false false = [.stop]'),
    ('dot',19,'bb23','bb21','scan true true true false false true true false = [.again]'),
    ('dot',(28,0),'1_usize','0_usize','offsets = [1,1,2,3,1]'),
    ('cwd',5,'bb8','bb6','current false false false = [.cwd,.errno,.fail]'),
    ('cwd',9,'34:','35:','current false true false = [.cwd,.errno,.double,.resize,.again]'),
    ('cwd',15,'bb18','bb17','current false true true = [.cwd,.errno,.double,.fail]'),
    ('cwd',(6,2),'1_usize','0_usize','cut = 1'),
    ('cwd',12,'2_usize','1_usize','mul = 2'),
    ('window',3,'bb4','bb6','readWindow true = [.probe,.errno,.fail]'),
    ('probeStdin',3,'bb4','bb5','classify true false = [.fail]'),
    ('probeStdin',3,'bb5','bb4','classify true true = [.no]'),
    ('probeError',2,'bb3','bb4','pending true true false = []'),
    ('probeError',4,'bb5','bb6','pending true false false = [.errno]'),
    ('confine',50,'bb51','bb66','prepare true false false false = [.probe,.restrict,.done]'),
    ('descriptor',1,'0_i32','1_i32','fd = [0,0,0,0]'),
    ('confine',52,'bb54','bb59','prepare true false true false = [.probe,.errno,.restrict,.done]'),
    ('confine',53,'bb55','bb59','prepare true true false false = [.probe,.name,.save,.restrict,.done]'),
    ('confine',61,'bb63','bb62','prepare true false false true = [.probe,.restrict,.fail]'),
    ('confine',70,'bb72','bb71','prepare false false false true = [.metadata,.fail]'),
    ('terminal',2,'4096','4095','capacity = 4096'),
    ('terminal',3,'bb8','bb4','nameCall false = [.name,.fail]'),
    ('tty',2,'bb4','bb5','tStart true = [.parse,.fail]'),
    ('tty',9,'bb13','bb12','tHelp true = [.help,.send]'),
    ('tty',9,'bb12','bb13','tVersion true = [.version,.send]'),
    ('tty',11,'115:','116:','silent true = [.silent,.again]'),
    ('tty',(20,0),'true','false','silentFlag = true'),
    ('tty',24,'bb25','bb30','report true true true false false true = [.diag,.usage]'),
    ('tty',31,'bb32','bb39','report false false false true false true = [.diag,.fail]'),
    ('tty',32,'bb38','bb33','report false true false true false true = [.fail]'),
    ('tty',39,'bb40','bb41','report false true true false false false = [.probe,.done]'),
    ('tty',42,'bb44','bb43','report false true false true false false = [.probe,.no]'),
    ('tty',46,'bb47','bb48','report false false true true false false = [.lookup,.probe,.diag,.fail]'),
    ('tty',54,'bb55','bb60','report false false true true false false = [.lookup,.probe,.diag,.fail]'),
    ('tty',(38,0),'4_i32','1_i32','tStatus = [2,3,3,2,4,0,1,3,4,3,1]'),
    ('tty',(59,0),'4_i32','1_i32','tStatus = [2,3,3,2,4,0,1,3,4,3,1]'),
    ('tty',(60,0),'not a','Not a','negative = [110,111,116,32,97,32,116,116,121,10]'),
    ('tty',61,'bb62','bb63','report false false false true true false = [.lookup,.probe,.text,.send,.fail]'))
