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
    return dict(route=route,helpArg=literal(81,-1),shortArg=literal(121,-1),usage=literal(92),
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
    verify(arch,out,'TerminalPath',code,hits,extract,'console',changes)
    return hits


changes = (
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
