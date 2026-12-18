"""Release control flow for process directory and input terminal observations."""
import ast, re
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
    require(s[52][1],'(_2.16: [bool; 3])[0 of 1] = move _65;')
    require(t[53][0],'_0 = copy ((_61 as Err).0: i32);')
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
        prepare=project(s,{50:'terminal',52:'isatty',58:'bad',64:1,67:'bad'},
                        {51:'probe',53:'name',55:'save',56:'restrict',65:'metadata',68:'save'},
                        50,{59:'[.done]',60:'[.fail]',69:'[.fail]',103:'[.done]'}),
        terminal=project(n,{3:('ok',0,1)},{2:'name',4:'nul',5:'copy',6:'check',8:'fail'}),
        fd='['+','.join(num(b,'i32') for b in (s[51],n[2],t[31],t[38]))+']',
        capacity=num(n[2],'usize'),
        tStart=project(t,{2:'bad'},{1:'parse',4:'fail'},stops={7:'[.next]'}),
        tHelp=ttyEvent(1),tVersion=ttyEvent(2),silent=ttyEvent(0),
        silentFlag=changes(t,20),initial=changes(t,5),
        tty=project(t,{24:'extra',30:'silent',33:'isatty',37:'missing',45:'isatty',52:'io'},
            {27:'diag',29:'usage',31:'probe',32:'lookup',34:'done',35:'no',38:'probe',
             40:'line',42:'send',48:'diag',50:'fail',51:'text send',53:'fail',54:'no'},10),
        negative=str(list(ast.literal_eval(t[51][0].split("const ")[1].split(" as ")[0]))),
        tStatus=numbers(t,(1,15,18,29,34,35,42,50,51,54)))


def validate(arch,files,out):
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn tty::run(' in p.read_text()]
    c,hits = group([port],arch,'Utilities',4,__name__,{'pwd','logical','dot','tty'}.__contains__)
    for title,keys in [('Platform',{'confine','terminal'}),('SystemCalls',{'cwd'})]:
        code,more = group(files,arch,title,len(keys),__name__,keys.__contains__)
        c.update(code)
        hits.update(more)
    require('const '+('17' if arch=='aarch64' else '79')+'_i64' in c['cwd'][4][-1],True)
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
    ('confine',50,'bb51','bb63','prepare true false false = [.probe,.restrict,.done]'),
    ('confine',51,'0_i32','1_i32','fd = [0,0,0,0]'),
    ('confine',52,'bb53','bb56','prepare true true false = [.probe,.name,.save,.restrict,.done]'),
    ('confine',58,'bb60','bb59','prepare true false true = [.probe,.restrict,.fail]'),
    ('confine',67,'bb69','bb68','prepare false false true = [.metadata,.fail]'),
    ('terminal',2,'4096','4095','capacity = 4096'),
    ('terminal',3,'bb8','bb4','nameCall false = [.name,.fail]'),
    ('tty',2,'bb4','bb5','tStart true = [.parse,.fail]'),
    ('tty',9,'bb13','bb12','tHelp true = [.help,.send]'),
    ('tty',9,'bb12','bb13','tVersion true = [.version,.send]'),
    ('tty',11,'115:','116:','silent true = [.silent,.again]'),
    ('tty',(20,0),'true','false','silentFlag = true'),
    ('tty',24,'bb25','bb30','report true true true false false = [.diag,.usage]'),
    ('tty',30,'bb31','bb32','report false true true false false = [.probe,.done]'),
    ('tty',33,'bb35','bb34','report false true false true false = [.probe,.no]'),
    ('tty',37,'bb38','bb39','report false false true true false = [.lookup,.probe,.diag,.fail]'),
    ('tty',45,'bb46','bb51','report false false true true false = [.lookup,.probe,.diag,.fail]'),
    ('tty',(50,0),'4_i32','1_i32','tStatus = [2,3,3,2,0,1,3,4,3,1]'),
    ('tty',(51,0),'not a','Not a','negative = [110,111,116,32,97,32,116,116,121,10]'),
    ('tty',52,'bb53','bb54','report false false false true true = [.lookup,.probe,.text,.send,.fail]'))
