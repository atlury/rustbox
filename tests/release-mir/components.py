"""Read scan guards and branches for lexical path operations from release MIR."""
import re
from compose import require
from launch_path import group,project,verify
from values import bodies,instructions
from primitive_bytes import constant


def extract(g):
    def scan(key,pc):
        guard = g[key][pc]
        limit, = re.findall(r'Gt\(move _\d+, const (\d+)_usize\)',guard[1])
        test = g[key][pc+2][-1]
        ((b,yes,no),) = re.findall(r'\[(\d+): bb(\d+), otherwise: bb(\d+)\]',test)
        require({int(yes),int(no)},{pc+3,pc+4})
        op = '==' if int(yes)==pc+3 else '!='
        return f'scan p {limit} (fun x => x {op} {b})'
    def single(key,pc):
        b, = re.findall(r'const b"(.)"',g[key][pc][0])
        return f'[{ord(b)}]'
    short = {'Le':'≤','Lt':'<'}[g['withSuffix'][8][2].split()[2].split('(')[0]]
    equal = {'15':'=','13':'≠'}[re.search(r'0: bb(\d+)',g['withSuffix'][12][-1])[1]]
    # The normal path after option and confinement success. Separate
    # the two arity tests so that both switch discriminants are observed.
    path = g['pathPart']
    def plan(n):
        return project(path,{31:'empty',37:'base',39:'absent',42:'multiple',45:n},
                       {},31,{32:'.missing',46:'.extra',47:'.pop',52:'.all'})
    def at(pc,pattern):
        value, = re.findall(pattern,' '.join(path[pc]))
        return value
    def eol(pc):
        return at(pc,r'const (\d+)_u8')
    return dict(one=plan(1),two=plan(2),many=plan(3),
                ending=project(path,{54:'zero'},{},54,{55:eol(55),56:eol(56)}),
                emit=project(path,{62:'base'},{},62,{64:'trim (leaf x) suffix',66:'parent x'}),
                fd=at(72,r'write_fd\(const (\d+)_i32'),
                baseEnd=scan('baseName',4),baseStart=scan('baseName',13),root=single('baseName',11),
                dirEnd=scan('dirName',1),dirStart=scan('dirName',8),dirParent=scan('dirName',15),
                dot=single('dirName',22),short=f'name.length {short} s.length',match=f'name.drop n {equal} s')


def validate(arch,files,out):
    core, = [p for p in files if p.name.startswith('rustbox_primitive_core-')]
    require(constant(core.read_text(),'basename_with_suffix::promoted[0]','&&[u8; 1]'),
            [['_1 = const b"/";','_0 = &_1;','return;']])
    c,hits = group([core],None,'NumberTools',3,__name__,{'baseName','withSuffix','dirName'}.__contains__)
    app, = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn run_path_part(' in p.read_text()]
    text = app.read_text()
    for i,(kind,assignment) in enumerate([('&u8','const 122_u8'),('&u8','const 97_u8'),
                                         ('&[&[u8]; 0]','[]'),('&&[u8; 8]','const b"basename"')]):
        require(constant(text,f'run_path_part::promoted[{i}]',kind),
                [[f'_1 = {assignment};','_0 = &_1;','return;']])
    body, = [b for _,sig,b in bodies(text) if sig.startswith('fn run_path_part::{closure#0}(')]
    require(instructions(body),[['// DBG: _3 = &((*_2).1: &[u8]);','_0 = copy ((*_2).1: &[u8]);','return;']])
    handler,sites = group([app],None,'ConsoleTools',1,__name__,lambda n:n=='pathPart')
    c.update(handler)
    hits.update(sites)
    verify(arch,out,'Components',c,hits,extract,'maximal',(
        ('pathPart',31,'0: bb34','0: bb32','plan true true false 1 = .all'),
        ('pathPart',39,'0: bb51','0: bb40','plan true false false 2 = .all'),
        ('pathPart',42,'otherwise: bb43','otherwise: bb44','plan true true true 2 = .all'),
        ('pathPart',45,'2: bb47','2: bb46','plan true true false 2 = .pop'),
        ('pathPart',(55,0),'0_u8','10_u8','delimiter true = 0'),
        ('pathPart',62,'0: bb66','0: bb64','part false none [97] = [46]'),
        ('pathPart',72,'1_i32','2_i32','send true true none [[97]] = (1,[97,0])'),
        ('baseName',6,'47:','46:','leaf [97,47] = [97]'),
        ('baseName',15,'47:','46:','leaf [97,47,98] = [98]'),
        ('baseName',(11,0),'b"/"','b"."','leaf [47,47] = [47]'),
        ('dirName',(1,1),'1_usize','2_usize','parent [97,47] = [46]'),
        ('dirName',10,'47:','46:','parent [97,47,98] = [97]'),
        ('dirName',(15,1),'1_usize','0_usize','parent [47,97] = [47]'),
        ('dirName',(22,0),'b"."','b"/"','parent [] = [46]'),
        ('withSuffix',(8,2),'Le(','Lt(','trim [97] (some [97]) = [97]'),
        ('withSuffix',12,'0: bb15','0: bb13','trim [97,98] (some [98]) = [97]'),
    ))
