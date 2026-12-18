"""Project the shared clear/reset console handler and its byte constants."""
import ast
import re
from compose import require
from launch_path import group, project, verify


def extract(c):
    p = c['console']
    def literal(pc,index=0):
        value, = re.findall(r'const (b"[^"]*")',p[pc][index])
        return str(list(ast.literal_eval(value)))
    require('::eq(move _5, move _6)' in p[90][-1],True)
    require('::eq(move _11, const console_more::run::promoted[3])' in p[94][-1],True)
    require('::ne(move _31, const console_more::run::promoted[2])' in p[116][-1],True)
    require('::ne(move _34, move _35)' in p[122][-1],True)
    for pc in (96,119,134):
        require('::is_empty(copy _2)' in p[pc][-1],True)
    for pc,arg in [(92,9),(113,29),(138,46)]:
        require(f'_0 = rustbox_sys::write_fd(const 1_i32, move _{arg})' in p[pc][-1],True)
    require('Terminal::probe_stdin()' in p[98][-1],True)
    require('const b"stty"' in p[103][0],True)
    require('promoted[0]' in p[103][1] and 'environment(move _17, move _18)' in p[103][-1],True)
    require('promoted[1]' in p[128][0] and 'confine(move _42)' in p[128][-1],True)
    require('::Err(move _38)' in p[126][0],True)
    require('::Err(move _22)' in p[112][0] and 'reset: standard input: Linux errno ' in p[109][-1],True)
    for pc in (107,132):
        require('_0 = ' in p[pc][-1] and '::from_residual(' in p[pc][-1],True)
    message, = re.findall(r'const "([^"]*)"',p[125][-1])
    route = project(p,{91:'help',95:'reset',97:'empty',99:('allowed',0,1),101:'tty',
                       105:('changed',0,1),117:'reset',120:'empty',123:('short',0,1),
                       130:('allowed',0,1),135:'empty'},
                    {92:'usage',98:'probe',112:'error',103:'sane',107:'error',
                     113:'restore',126:'invalid',128:'streams',132:'error',136:'all',137:'screen',138:'send'},81)
    read,write = c['rawState'],c['setTerm']
    require('const 21505_i32' in read[2][-1] and '::Err(move _7)' in read[5][0],True)
    require('::Ok(move _8)' in read[6][1],True)
    require((write[2][0],write[3][0]),('_7 = const 21507_i32;','_7 = const 21506_i32;'))
    require('ioctl(move _6, move _7, copy _3)' in write[4][-1],True)
    for block in (read[3],write[5]):
        require('Lt(' in block[0] and 'const 0_i32' in block[0],True)
    require('::Err(move _8)' in write[7][0] and '::state(' in write[8][-1],True)
    require('::from_residual(' in write[13][-1],True)
    for pc,field in ((17,0),(19,1),(21,3),(23,2),(30,4)):
        require(f'(_14.{field}:' in write[pc][0] and 'Ne(' in write[pc][-2],True)
    for pc in (25,26):
        require('.5:' in write[pc][0] and 'end: 19_usize' in write[pc][-1],True)
    require('::ne(' in write[27][-1],True)
    require('::Err(22_i32)' in write[32][0] and '::Ok(())' in write[33][0],True)
    raw = project(read,{3:'failed'},{2:'read',5:'error',6:'ok'})
    update = project(write,{1:'drain',5:'failed',10:'lost',17:'i',19:'o',21:'l',23:'c',28:'cc',30:'line'},
                     {2:'wait',3:'now',4:'apply',7:'error',8:'read',13:'error',32:'mismatch',33:'ok'})
    return dict(raw=raw,update=update,route=route,helpArg=literal(81,-1),shortArg=literal(121,-1),usage=literal(92),
                restore=literal(113),allBytes=literal(136),screen=literal(137),error=str(list(message.encode())))


def validate(arch,files,out):
    inputs = [p for p in files if p.name.startswith('rustbox_primitives-') and 'fn console_more::run(' in p.read_text()]
    code,hits = group(inputs,None,'ConsoleTools',1,__name__,lambda n:n=='console')
    text = inputs[0].read_text()
    for i,fragment in enumerate(('const b"sane"','_1 = [];','const b"clear"','const b"reset"')):
        section = text.split(f'\nconst console_more::run::promoted[{i}]:')[1].split('\n}',1)[0]
        require(fragment in section and '_0 = &_1;' in section,True)
    p = code['console']
    require(p[0][0],'_3 = PtrMetadata(copy _1);')
    for name in (b'clear',b'reset'):
        tests = {pc:len(name) for pc in (0,15,25,35,47)}
        for pc in (48,*range(53 if name==b'clear' else 57,57 if name==b'clear' else 61)):
            index, = re.findall(r'\[(\d+) of 5\]',p[pc][-1])
            tests[pc] = name[int(index)]
        require(project(p,tests,{},0,{81:'terminal'}),'terminal')
    states,more = group(files,arch,'Platform',2,__name__,{'rawState','setTerm'}.__contains__)
    code.update(states)
    hits.update(more)
    verify(arch,out,'TerminalPath',code,hits,extract,'rawState',changes)
    return hits


changes = (
    ('rawState',3,'bb4','bb6','raw true = [.read,.error]'),
    ('setTerm',1,'bb2','bb3','update true true false false false false false false false = [.wait,.apply,.error]'),
    ('setTerm',5,'bb6','bb8','update false true false false false false false false false = [.now,.apply,.error]'),
    ('setTerm',10,'bb13','bb12','update true false true false false false false false false = [.wait,.apply,.read,.error]'),
    ('setTerm',28,'bb29','bb30','update true false false false false false false true false = [.wait,.apply,.read,.mismatch]'),
    ('setTerm',30,'bb31','bb33','update true false false false false false false false true = [.wait,.apply,.read,.mismatch]'),
    ('console',91,'bb92','bb94','route false true false false true false true = [.usage]'),
    ('console',95,'bb115','bb96','route false false true false true false true = [.streams,.all,.send]'),
    ('console',97,'bb116','bb98','route true false false true true false true = [.invalid]'),
    ('console',99,'bb102','bb113','route true false true false false true true = [.probe,.error]'),
    ('console',101,'bb103','bb113','route true false true false true true true = [.probe,.sane,.restore]'),
    ('console',105,'bb107','bb106','route true false true false true true false = [.probe,.sane,.error]'),
    ('console',117,'bb118','bb119','route true false false true true false true = [.invalid]'),
    ('console',120,'bb128','bb121','route false false true false true false true = [.streams,.all,.send]'),
    ('console',123,'bb124','bb127','route false false false false true false true = [.invalid]'),
    ('console',123,'bb127','bb124','route false false false true true false true = [.streams,.screen,.send]'),
    ('console',130,'bb132','bb131','route false false false true false false true = [.streams,.error]'),
    ('console',135,'bb136','bb137','route false false true false true false true = [.streams,.all,.send]'),
    ('console',135,'bb137','bb136','route false false false true true false true = [.streams,.screen,.send]'),
    ('console',(81,-1),'--help','--heLp','helpArg = [45,45,104,101,108,112]'),
    ('console',(121,-1),'-x','-X','shortArg = [45,120]'),
    ('console',(136,0),'3J','2J','allBytes = [27,91,72,27,91,50,74,27,91,51,74]'),
    ('console',(137,0),'2J','3J','screen = [27,91,72,27,91,50,74]'),
    ('console',(113,0),'1bc','1bd','restore = [27,99]'))
