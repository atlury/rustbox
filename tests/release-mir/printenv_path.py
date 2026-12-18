"""Follow the printenv iterator, record buffer and error paths in release MIR."""
import re
from abi import graph
from compose import require
from launch_path import check_layouts, group, project, verify
from values import bodies, instructions


def extract(c):
    p,g,q,v = (c[k] for k in ('printenv','getopt','quoteStyle','visit'))
    def number(code,pc,kind):
        n, = re.findall(r'const (\d+)_'+kind,' '.join(code[pc]))
        return n
    def numbers(kind,*pcs):
        return '['+','.join(number(p,i,kind) for i in pcs)+']'
    def option(tag):
        return project(p,{8:'more',9:tag,11:48},{12:'version',13:'help',15:'write',18:'write',20:'nul'},
                       8,{7:'[.next]',10:'[.run]'})
    def boolean(pc):
        value, = re.findall(r'const (true|false)',' '.join(p[pc]))
        return value
    def quoted(tag):
        return project(p,{43:tag},{},43,{44:'false',45:'true'})
    def field(line):
        slot, = re.findall(r'\)\.(\d+): alloc::vec::Vec<u8>',line)
        return slot
    require('const StopAtFirstNonOpt' in p[1][-1],True)
    require(p[4][0],'_0 = copy ((_7 as Err).0: i32);')
    require(p[61][0],'_0 = copy ((_72 as Err).0: i32);')
    require(p[92][0],'_0 = copy ((_113 as Err).0: i32);')
    require(p[97][0],'_119 = Eq(move _81, move _120);')
    require(p[57][1],'_71 = copy _30;')
    require(p[88][1],'_112 = copy _30;')
    require(p[58][0],'_74 = &_32;')
    require(p[89][0],'_115 = &_32;')
    require(p[62][0],'_77 = &mut _32;')
    require(p[93][0],'_118 = &mut _32;')
    require('const ShellEscape)' in q[31][-1],True)
    require('const ports::printenv::run::promoted[1]' in p[70][-1],True)
    require('::find::<' in p[76][-1],True)
    require('::for_each_env' in c['vars'][1][-1],True)
    require('::visit_entries' in c['eachEnv'][0][-1],True)
    require(g[4][0],'_5 = const true;')
    require('promoted[4]' in g[2][-1],True)
    return dict(
        start=project(p,{2:'bad'},{1:'parse',4:'fail'},stops={7:'[.next]'}),
        stop=project(g,{3:1},{4:'stop'},3,{6:'[.scan]'}),
        operand=project(g,{23:1},{},23,{24:'[.tail]',29:'[.scan]'}),
        help=option(1),version=option(2),nul=option(0),initial=boolean(5),enabled=boolean(20),
        mode=project(p,{10:'nul',27:'empty'},{23:'zero',24:'lf',25:'init',28:'allStyle',29:'vars',
                     64:'oneStyle',65:'vars'},10,{32:'[.all]',68:'[.named]'}),
        forceAll=boolean(28),forceOne=boolean(64),
        style=project(q,{0:'nul',2:'all',4:'tty',8:'present',13:'known',33:'literal'},
            {1:'raw',3:'probe',6:'raw',7:'env',12:'style',25:'warn',31:'choose',34:'raw',35:'quote'}),
        styles='['+','.join(quoted(i) for i in range(10))+']',
        walk=project(v,{2:'absent',5:'endOfTable'},{7:'entry',9:'visit',10:'advance',12:'done'},
                     2,{1:'[.next]'}),
        step=number(v,10,'usize'),
        slots='['+','.join(map(field,(p[34][1],p[34][2],c['key'][0][1],p[78][1])))+']',
        all=project(p,{33:'more',34:'quote',42:'empty',43:('always',1,0)},
            {35:'done',37:'quotedName',40:'equals',47:'quotedValue',53:'name',54:'equals',55:'value'},
            33,{57:'[.ready]'}),
        named=project(p,{69:'more',72:'assignment',77:'found',78:'quote',97:'complete'},
            {70:'check',76:'find',80:'quotedValue',86:'value',98:'done',99:'missing'},
            69,{88:'[.ready]',68:'[.next]'}),
        listWrite=project(p,{60:'bad'},{57:'term',59:'write',61:'fail',62:'clear'},57,{32:'[.next]'}),
        nameWrite=project(p,{91:'bad'},{88:'term',90:'write',92:'fail',93:'clear',94:'count'},88,{68:'[.next]'}),
        chars=numbers('u8',23,24,40,54),counts=numbers('usize',66,94),
        codes=numbers('i32',1,15,18,35,59,90,98,99))


def validate(arch,files,out):
    check_layouts(arch,out,('rustbox_primitive_core',),{
        'quote::QuotingStyle':'Literal C CMaybe Escape Locale Clocale Shell ShellAlways ShellEscape ShellEscapeAlways'})
    port, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn printenv::run(' in p.read_text()]
    c,hits = {},{}
    for title,keys in [('Operands',{'printenv'}),('TextStreams',{'quoteStyle'}),
                       ('FileBindings',{'visit','eachEnv','vars'}),('CoreTools',{'getopt'})]:
        paths = [port] if title in ('Operands','TextStreams') else files
        code,more = group(paths,None if title=='CoreTools' else arch,title,len(keys),__name__,keys.__contains__)
        c.update(code)
        hits.update(more)
    text = port.read_text()
    (pos,sig,body), = [row for row in bodies(text) if row[1].startswith('fn printenv::run::{closure#0}(')]
    require(graph(body),"""_6 = no_retag copy (*_2); _3 = &((*_6).0: alloc::vec::Vec<u8>); _5 = alloc::vec::Vec::<u8>::as_slice(move _3) -> [return: bb1, unwind unreachable];
_4 = &_5; _7 = no_retag copy ((*_1).0: &&[u8]); _0 = <&[u8] as PartialEq>::eq(move _4, move _7) -> [return: bb2, unwind unreachable];
return;""")
    c['key'] = instructions(body)
    hits[port.name,text.count('\n',0,pos)+1,sig] = __name__,'key'
    verify(arch,out,'PrintenvPath',c,hits,extract,'printenv',changes)
    return hits


changes = (
    ('printenv',2,'bb4','bb5','start true = [.parse,.fail]'),
    ('getopt',3,'bb4','bb5','stopping = [.stop,.scan]'),
    ('getopt',23,'bb24','bb29','operand = [.tail]'),
    ('printenv',9,'bb13','bb12','help true = [.help,.write]'),
    ('printenv',9,'bb12','bb13','version true = [.version,.write]'),
    ('printenv',11,'48:','49:','nul true = [.nul,.next]'),
    ('printenv',(20,0),'true','false','enabled = true'),
    ('printenv',(23,0),'0_u8','10_u8','chars = [0,10,61,61]'),
    ('printenv',(24,0),'10_u8','0_u8','chars = [0,10,61,61]'),
    ('printenv',27,'bb28','bb64','mode true true = [.zero,.init,.allStyle,.vars,.all]'),
    ('printenv',28,'true','false','forceAll = true'),
    ('printenv',64,'false','true','forceOne = false'),
    ('quoteStyle',0,'bb1','bb2','style true true false false false false = [.raw]'),
    ('quoteStyle',2,'bb7','bb3','style false true false false false false = [.env,.choose,.quote]'),
    ('quoteStyle',4,'bb6','bb5','style false false false false false false = [.probe,.raw]'),
    ('quoteStyle',13,'bb14','bb15','style false true false true false false = [.env,.style,.warn,.choose,.quote]'),
    ('quoteStyle',33,'bb34','bb35','style false true false true true true = [.env,.style,.choose,.raw]'),
    ('visit',2,'bb3','bb4','walk true false = [.done]'),
    ('visit',5,'bb6','bb7','walk false true = [.done]'),
    ('visit',10,'1_usize','0_usize','step = 1'),
    ('printenv',33,'bb35','bb34','listing false false false false = [.done]'),
    ('printenv',34,'bb36','bb53','listing true true false false = [.quotedName,.equals,.quotedValue,.ready]'),
    ('printenv',42,'bb43','bb46','listing true true true false = [.quotedName,.equals,.ready]'),
    ('printenv',43,'7:','6:','styles = [false,true,false,false,false,false,false,true,false,true]'),
    ('printenv',54,'61_u8','62_u8','chars = [0,10,61,61]'),
    ('key',(0,1),'.0:','.1:','slots = [0,1,0,1]'),
    ('printenv',(78,1),'.1:','.0:','slots = [0,1,0,1]'),
    ('printenv',69,'bb71','bb70','named false true false false true = [.done]'),
    ('printenv',72,'bb73','bb74','named true true false false false = [.check,.next]'),
    ('printenv',77,'bb95','bb78','named true false false false false = [.check,.find,.next]'),
    ('printenv',78,'bb85','bb79','named true false true false false = [.check,.find,.value,.ready]'),
    # Skip publication until after iteration, as in the old accumulating loops.
    ('printenv',57,'bb58','bb32','listWrite false = [.term,.write,.clear,.next]'),
    ('printenv',88,'bb89','bb94','nameWrite false = [.term,.write,.clear,.count,.next]'),
    ('printenv',59,'bb60','bb63','listWrite false = [.term,.write,.clear,.next]'),
    ('printenv',90,'bb91','bb94','nameWrite false = [.term,.write,.clear,.count,.next]'),
    ('printenv',60,'bb61','bb62','listWrite true = [.term,.write,.fail]'),
    ('printenv',91,'bb92','bb93','nameWrite true = [.term,.write,.fail]'),
    ('printenv',(94,0),'1_usize','0_usize','counts = [0,1]'),
    ('printenv',97,'bb99','bb98','named false false false false false = [.missing]'),
    ('printenv',(98,0),'0_i32','1_i32','codes = [2,2,2,0,2,2,0,1]'),
    ('printenv',(99,0),'1_i32','0_i32','codes = [2,2,2,0,2,2,0,1]'))
