"""Evaluate the finite information messages reached by true and false in release MIR."""
import ast
import re
from pathlib import Path

from booleans import information
from compose import require
from fragments import mir_text
from launch_path import group
from port_paths import Machine, NONZERO, WRITE_ERRNO, load, scenarios
from primitive_bytes import byte_const


def literal(block):
    value, = re.findall(r'const (b'+mir_text+')', ' '.join(block))
    return ast.literal_eval(value)


def footer(code,name):
    return literal(code[0])+name+literal(code[3])


def message(g,constants,call):
    # All local bindings, operands, switch targets and fallthroughs are
    # checked against the full normalized bodies before specialization.
    fn,(name,parameter) = call
    if fn=='true_false::help_text':
        h = g['boolHelp']
        branch = h[2-int(parameter)]
        label = ast.literal_eval(branch[0].split('const ')[1][:-1]).encode()
        return (literal(h[4])+name+literal(h[6])+name+literal(h[8])+literal(branch)
                +constants['HELP']+constants['VERSION']
                +footer(g['warning'],label)+footer(g['report'],label))
    require(fn,'format_version')
    author, = parameter
    # append_authors takes the one-element arm, then indexes slot zero.
    return (ast.literal_eval(name).encode()+literal(g['versionText'][3])
            +ast.literal_eval(author).encode()+literal(g['authors'][5]))


def diagnostic(g,call,errno):
    name,(some,code),msg = call
    require((some,code),(1,WRITE_ERRNO))
    sep = int(re.search(r'const (\d+)_u8',g['separator'][0][1])[1])
    short = name.rsplit(bytes([sep]),1)[-1]
    err = g['diagnostic']
    delimiter = literal(err[3])
    end = int(re.search(r'const (\d+)_u8',err[11][-1])[1])
    table = g['errno']
    cases = dict(re.findall(r'(\d+): bb(\d+)',table[0][-1]))
    if str(errno) in cases:
        reason = literal(table[int(cases[str(errno)])])
    else:
        # The default block forwards the original i32 to the only Display
        # argument. The format has a length-prefixed literal, then slot 0.
        fmt = ast.literal_eval(re.search(r'const (b"[^"]+")',table[42][-1])[1])
        require(fmt[1+fmt[0]:],bytes([192,0]))
        reason = fmt[1:1+fmt[0]]+str(errno).encode()
    return short+delimiter+msg+delimiter+reason+bytes([end])


def validate(arch,proof):
    deps = proof/'build'/(arch+'-unknown-linux-musl/release/deps')
    app, = [f for f in deps.glob('rustbox_primitives-*.mir') if 'fn primitives(' in f.read_text()]
    core, = deps.glob('rustbox_primitive_core-*.mir')
    g = {}
    for title,keys in [('Operands',{'boolHelp','boolRun'}),('CoreTools',{'authors','errno'}),
                       ('BooleanMessages',{'short','separator','diagnostic','versionText','asBytes','warning','report'})]:
        blocks,_ = group([app,core],None,title,len(keys),__name__,keys.__contains__)
        g.update(blocks)
    text = core.read_text()
    constants = {k:bytes(byte_const(text,k+'_OPTION_DESCRIPTION')) for k in ('HELP','VERSION')}
    machine = Machine(load(app))
    reasons = {int(n):msg for n,msg in (line.split('\t') for line in
               Path(__file__).with_name('errno.tsv').read_text().splitlines())}
    require(len(reasons),39)
    require(set(map(int,re.findall(r'(\d+): bb',g['errno'][0][-1]))),{0,*reasons})
    reasons.update({15:'Unknown error 15',4095:'Unknown error 4095'})
    paths = set()
    covered = set()
    for name in ('true','false'):
        handler = 'ports::true_false::run_'+name
        for argv,mode,case,expected,_ in scenarios(name,'env','Output',handler):
            calls,result = machine.replay(argv,NONZERO if mode else 0,mode==2,mode==1)
            require(calls,expected)
            if mode==2:
                continue
            _,info,failed = case
            require(result,('exit',1) if name=='false' or (info and failed) else ('return',0))
            if not info:
                covered.add((name,'silent'))
                continue
            flag = argv[-1].decode()
            request = calls[2][1]
            require(message(g,constants,request),information(name,flag))
            if failed:
                require(machine.replay(argv,NONZERO,False,True,False),(calls,result))
                for errno,reason in reasons.items():
                    require(diagnostic(g,calls[3][1],errno),f'{name}: write error: {reason}\n'.encode())
            paths.add((argv,mode))
            covered.add((name,flag))
    require(len(paths),32)
    # Re-evaluate altered operands after graph validation. These checks
    # exercise the projection itself independently of the template gate.
    changes = [('boolHelp',1,'success','failure'),('boolHelp',2,'false','true'),
               ('report',3,'issues','problems'),('warning',0,'shell','terminal'),
               ('versionText',3,'0.1.0','1.0.0'),('authors',5,'.','!'),
               ('diagnostic',3,': ','- '),('diagnostic',11,'10_u8','13_u8'),
               ('errno',15,'No space','No room'),('errno',42,'Unknown','Generic')]
    for key,i,old,new in changes:
        block = g[key][i]
        g[key][i] = [s.replace(old,new) for s in block]
        name = 'false' if key=='boolHelp' and i==2 else 'true'
        flag = '--version' if key in ('authors','versionText') else '--help'
        calls,_ = machine.replay((name.encode(),flag.encode()),NONZERO,False,True)
        if key in ('diagnostic','errno'):
            errno = 4095 if i==42 else 28
            require(diagnostic(g,calls[3][1],errno)==f'true: write error: {reasons[errno]}\n'.encode(),False)
        else:
            require(message(g,constants,calls[2][1])==information(name,flag),False)
        g[key][i] = block
    print(arch,len(paths),'compiled Boolean output paths and',len(changes),'altered messages rejected')
    return covered
