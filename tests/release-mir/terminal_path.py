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
    require('::ne(move _29, const console_more::run::promoted[2])' in p[118][-1],True)
    require('::ne(move _32, move _33)' in p[124][-1],True)
    for pc in (96,121,136):
        require('::is_empty(copy _2)' in p[pc][-1],True)
    for pc,arg in [(92,9),(115,27),(140,44)]:
        require(f'_0 = rustbox_sys::write_fd(const 1_i32, move _{arg})' in p[pc][-1],True)
    require('::confine(const Env)' in p[98][-1],True)
    require('::is_tty(move _14, const 0_i32)' in p[102][-1],True)
    require('const b"stty"' in p[107][0],True)
    require('promoted[0]' in p[107][1] and 'environment(move _23, move _24)' in p[107][-1],True)
    require('promoted[1]' in p[130][0] and 'confine(move _40)' in p[130][-1],True)
    require('::Err(move _36)' in p[128][0],True)
    for pc in (103,111,134):
        require('_0 = ' in p[pc][-1] and '::from_residual(' in p[pc][-1],True)
    message, = re.findall(r'const "([^"]*)"',p[127][-1])
    route = project(p,{91:'help',95:'reset',97:'empty',100:('allowed',0,1),105:'tty',
                       109:('changed',0,1),119:'reset',122:'empty',125:('short',0,1),
                       132:('allowed',0,1),137:'empty'},
                    {92:'usage',98:'env',102:'testTty',103:'error',107:'sane',111:'error',
                     115:'restore',128:'invalid',130:'streams',134:'error',138:'all',139:'screen',140:'send'},81)
    return dict(route=route,helpArg=literal(81,-1),shortArg=literal(123,-1),usage=literal(92),
                restore=literal(115),allBytes=literal(138),screen=literal(139),error=str(list(message.encode())))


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
    ('console',95,'bb117','bb96','route false false true false true false true = [.streams,.all,.send]'),
    ('console',97,'bb118','bb98','route true false false true true false true = [.invalid]'),
    ('console',100,'bb103','bb102','route true false true false false true true = [.env,.error]'),
    ('console',105,'bb106','bb113','route true false true false true true true = [.env,.testTty,.sane,.restore]'),
    ('console',109,'bb111','bb110','route true false true false true true false = [.env,.testTty,.sane,.error]'),
    ('console',119,'bb120','bb121','route true false false true true false true = [.invalid]'),
    ('console',122,'bb130','bb123','route false false true false true false true = [.streams,.all,.send]'),
    ('console',125,'bb126','bb129','route false false false false true false true = [.invalid]'),
    ('console',125,'bb129','bb126','route false false false true true false true = [.streams,.screen,.send]'),
    ('console',132,'bb134','bb133','route false false false true false false true = [.streams,.error]'),
    ('console',137,'bb138','bb139','route false false true false true false true = [.streams,.all,.send]'),
    ('console',137,'bb139','bb138','route false false false true true false true = [.streams,.screen,.send]'),
    ('console',(81,-1),'--help','--heLp','helpArg = [45,45,104,101,108,112]'),
    ('console',(123,-1),'-x','-X','shortArg = [45,120]'),
    ('console',(138,0),'3J','2J','allBytes = [27,91,72,27,91,50,74,27,91,51,74]'),
    ('console',(139,0),'2J','3J','screen = [27,91,72,27,91,50,74]'),
    ('console',(115,0),'1bc','1bd','restore = [27,99]'))
