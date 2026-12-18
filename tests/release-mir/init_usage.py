"""Project non-PID-1 help, refusal and diagnostic paths from the init release."""
import ast
import re
import abi
from compose import require
from launch_path import group, project, verify
from output_path import function


def bindings(app, code):
    def promoted(key):
        body, = re.findall(r'^const '+re.escape(key)+r': [^\n]+\n(.*?)^}',app,re.M|re.S)
        return abi.graph(body)

    require(promoted('command::promoted[1]'),'_1 = const "--help"; _0 = &_1; return;')
    require(promoted('helpers::run::promoted[0]'),'_1 = [const "--help"]; _0 = &_1; return;')
    for i,name in enumerate(('crontab',None,'udhcpc')):
        key = 'run::{closure#'+str(i)+'}'
        path = function(app,key).splitlines()
        start = 7 if name else 5
        dest = 4 if name else 0
        require(path[:3],[
            f'_{start} = <alloc::string::String as Deref>::deref(move _2) -> [return: bb1, unwind unreachable];',
            f"_{start-1} = core::str::<impl str>::rsplit::<char>(move _{start}, const '/') -> [return: bb2, unwind unreachable];",
            f"_{start-2} = &mut _{start-1}; _{dest} = <core::str::RSplit<'_, char> as Iterator>::next(move _{start-2}) -> [return: bb3, unwind unreachable];"])
        if name:
            key += '::promoted[0]'
            require(path[3:], [f'_3 = &_4; _0 = <Option<&str> as PartialEq>::eq(move _3, const {key}) -> [return: bb4, unwind unreachable];','return;'])
            require(promoted(key),f'_3 = const "{name}"; _2 = &(*_3); '
                    '_1 = Option::<&str>::Some(move _2); _0 = &_1; return;')
        else:
            require(path[3:],['return;'])
    from help_replay import helper_usage, invalid
    for key,pc,name in [('command',11,'crontab'),('helpers',21,'logger'),('dhcp',20,'udhcpc')]:
        block = code[key][pc]
        require('write_fd(const 1_i32,' in block[-1],True)
        require(ast.literal_eval(re.search(r'const (b".*?") as &',block[0])[1]),helper_usage[name])
    require(b'ERROR: '+literal(code['validate'],93).encode()+b'\n',invalid)


def literal(code,pc):
    return re.search(r'const "([^"]+)"',code[pc][-1])[1]


def extract(c):
    r,u,h,d,v = (c[n] for n in ('run','usage','helpers','dhcp','validate'))
    def exits(code,*pcs):
        return {i:'[.exit '+re.search(r'exit\(const (\d+)_i32\)',code[i][-1])[1]+']' for i in pcs}

    def comparisons(code,pcs,var):
        return {int(re.search(r'return: bb(\d+)',code[i][-1])[1]):f'({var} == "{literal(code,i)}")'
                for i in pcs}

    def reply(start,diag):
        return project(r,{start:'failed'},{diag:'diagnostic',204:'ok'},start,exits(r,diag+1))

    # The version guard precedes basename dispatch. Continue at bb60 only
    # for rust-init, and stop before any validated administrative action.
    def route(main):
        return project(r,{16:'(name == "crontab")',28:1,51:'(name == "udhcpc")',
                          **comparisons(r,range(29,34),'name')},{},13,
                       {18:'[.cron]',40:'[.helper]',53:'[.dhcp]',60:main})

    main = project(r,{61:'missing',74:('alone',2,3),81:'invalid',**comparisons(r,range(66,69),'arg')},
                   {62:'usage',75:'usage',80:'check',84:'diagnostic',204:'ok'},60,
                   {86:'[.action]',**exits(r,63,85)})
    # One or two words. The final singleton comparison at bb50 assigns
    # the Boolean directly instead of branching to a separate match arm.
    words = [6,*range(10,17),18,21,23,37,*range(39,49)]
    checks = {4:1,7:('single',1,2),36:('single',1,2),63:2,**comparisons(v,words,'arg'),
              91:f'(arg == "{literal(v,50)}")'}
    dhcp = {int(re.search(r'return: bb(\d+)',d[i][-1])[1]):int(literal(d,i)=='--help')
            for i in (10,12,13,14,15,17,19)}
    return dict(
        dispatch=project(r,{4:2,7:0},{},3,{8:'[.version]',13:route('[.main]')}),
        mode=project(h,comparisons(h,[0,2,3,5],'name'),{1:'ordinary',4:'kernelLog',6:'cpu',11:'execute'},
                     0,{12:'[.setup]'}),
        main=project(r,{4:('alone',2,3),7:'(arg == "--version")'},{},3,{8:'[.version]',13:main}),
        usage=project(u,{2:'failed'},{0:'write',6:'ok'},0,exits(u,4)),
        validate=project(v,checks,{94:'refused'},0,
                         {i:'[.action]' for i in (8,17,19,22,24,38,49,81,82,92)}),
        helpers=project(h,{15:'failed',20:1},{12:'setup',18:'refused',21:'write'},12,{24:'[.action]'}),
        command=project(c['command'],{2:'failed',4:1,10:1},{0:'setup',5:'refused',11:'write'},
                        0,{7:'[.refused]',13:'[.action]'}),
        dhcp=project(d,{2:'failed',8:1,**dhcp},{0:'setup',5:'refused',20:'write'},0,{11:'[.refused]'}),
        cronReply=reply(19,22),helperReply=reply(41,45),dhcpReply=reply(54,57))


def validate(arch,files,out):
    names = {'run','usage','command','dhcp','helpers','validate'}
    code,hits = group(files,arch,'InitAdmin',len(names),__name__,names.__contains__)
    app, = [p for p in files if p.name.startswith('rust_init-')]
    bindings(app.read_text(),code)
    changes = [
        ('run',38,'bb39','bb30','dispatch "logger" = [.helper]'),
        ('run',4,'bb12','bb5','cli "--version" false false true = refusal'),
        ('run',74,'bb77','bb75','cli "--help" false false true = refusal'),
        ('run',81,'bb82','bb86','cli "unknown" false true true = refusal'),
        ('run',63,'1_i32','0_i32','cli "" true false true = [.usage, .exit 1]'),
        ('usage',2,'bb3','bb5','send true = [.write, .exit 1]'),
        ('validate',5,'bb93','bb92','checkArg "--version" false = [.refused]'),
        ('validate',91,'bb93','bb92','checkArg "unknown" true = [.refused]'),
        ('helpers',10,'bb11','bb2','mode "getty" = [.execute, .setup]'),
        ('helpers',20,'bb21','bb24','helper false = [.setup, .write]'),
        ('command',10,'bb11','bb13','cron false = [.setup, .write]'),
        ('dhcp',21,'bb20','bb11','client false = [.setup, .write]')]
    for key,pc,reply,branch,bad,good in [('command',23,'cron',2,5,4),('helpers',46,'helper',15,18,17),
                                         ('dhcp',58,'client',2,5,4)]:
        changes.append(('run',pc,'1_i32','2_i32',reply+'Reply true = [.diagnostic, .exit 1]'))
        changes.append((key,branch,f'1: bb{bad}',f'1: bb{good}',reply+' true = [.setup, .refused]'))
    verify(arch,out,'InitUsage',code,hits,extract,'run',changes)
    return hits
