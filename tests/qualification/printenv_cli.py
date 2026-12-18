"""Installed printenv tests with synthetic environments and bounded memory."""
from contextlib import ExitStack
import hashlib, os, resource, select, signal, subprocess, tempfile, termios
import booleans, boundary, standard_cli


def limit_space():
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    resource.setrlimit(resource.RLIMIT_AS,(24<<20,24<<20))


def check(stage,workspace,files,snapshot,record):
    for entry in ('printenv','rustbox-env','rustbox-primitives'):
        binary = (stage/entry).resolve(strict=True)
        print('PRINTENV',os.uname().machine,stage.parts[1],entry,binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace(),ExitStack() as stack:
        files()
        idle,feed = boundary.pipe(stack)
        full = stack.enter_context(open('/dev/full','wb'))
        before = snapshot()
        for index,route in enumerate(([],['rustbox-env'],['rustbox-primitives'],['rustbox-primitives','rustbox-env'])):
            cmd = [*route,'printenv']
            cmd[0] = stage/cmd[0]

            def result(label,ok,detail):
                record('printenv',str(index)+'-'+label,ok and before==snapshot(),detail)

            # One input value can be requested many times. The entire answer
            # is larger than the process address-space limit on purpose.
            value = bytes(range(1,256))*257
            repeats = 512
            for label,count,sink in [('control',1,None),('repeat',repeats,None),('reject',repeats,full)]:
                with tempfile.TemporaryFile() as output:
                    p = subprocess.run(cmd+['-0']+['VALUE']*count,env={b'VALUE':value},
                        stdin=idle,stdout=sink or output,stderr=subprocess.PIPE,preexec_fn=limit_space,timeout=15)
                    output.seek(0)
                    if sink is None:
                        ok = p.returncode==0 and not p.stderr and all(
                            output.read(len(value)+1)==value+b'\0' for _ in range(count))
                    else:
                        ok = p.returncode==2 and p.stderr==b'printenv: write error: No space left on device\n'
                    result(label,ok and not output.read(1),(p.returncode,p.stderr,os.fstat(output.fileno()).st_size))

            def run(label,args,env,rc=0,out=b'',err=b'',stdout=subprocess.PIPE,stderr=subprocess.PIPE,**kw):
                p = subprocess.run([*cmd,*args],env=env,timeout=6,stdin=idle,stdout=stdout,stderr=stderr,**kw)
                actual = p.returncode,p.stdout or b'',p.stderr or b''
                result(label,actual==(rc,out,err),(args,actual,(rc,out,err)))

            sample = {b'Z':b'end',b'A':b'one',b'EMPTY':b'',b'--help':b'data',b'-0':b'flag'}
            ordered = b'Z=end\nA=one\nEMPTY=\n--help=data\n-0=flag\n'
            run('all',[],sample,out=ordered)
            run('none',[],{})
            run('none-nul',['--null'],{})
            run('empty',['EMPTY'],sample,out=b'\n')
            run('missing',['absent'],sample,1)
            run('case',['a'],sample,1)
            run('mixed',['Z','?','A','Z'],sample,1,b'end\none\nend\n')
            run('assignment',['Z=end','Z'],sample,1,b'end\n')
            run('empty-key',[''],sample,1)
            run('stop',['A','--help','-0'],sample,out=b'one\ndata\nflag\n')
            run('posix',['A','--help','-0'],{**sample,b'POSIXLY_CORRECT':b'1'},out=b'one\ndata\nflag\n')
            run('delimiter',['--','--help','-0'],sample,out=b'data\nflag\n')
            run('end',['--'],sample,out=ordered)
            run('bundle',['-00','--null','Z','A','Z'],sample,out=b'end\0one\0end\0')
            run('null-missing',['-0','A','?','EMPTY','Z'],sample,1,b'one\0\0end\0')
            raw = {b'\xff':b'\n\x80=\t',b'X':b'a=b',b'Y':b'one two',b'END':b''}
            run('raw',['-0'],raw,out=b'\xff=\n\x80=\t\0X=a=b\0Y=one two\0END=\0')
            run('raw-select',[b'X',b'\xff',b'Y'],raw,out=b'a=b\n\n\x80=\t\none two\n')
            run('default-style',[],{'A':'x y','B':'a=b'},out=b"A='x y'\nB='a=b'\n")
            for style in ('literal','shell','shell-always','shell-escape','shell-escape-always',
                          'c','c-maybe','escape','locale','clocale','bogus'):
                env = {'A':'x y','EMPTY':'','QUOTING_STYLE':style}
                if style in ('shell-always','shell-escape-always'):
                    expected = "'A'='x y'\n'EMPTY'=''\n'QUOTING_STYLE'='%s'\n"
                elif style in ('c','clocale'):
                    empty = '""' if style=='c' else ''
                    expected = '"A"="x y"\n"EMPTY"='+empty+'\n"QUOTING_STYLE"="%s"\n'
                elif style=='locale':
                    expected = "'A'='x y'\n'EMPTY'=\n'QUOTING_STYLE'='%s'\n"
                elif style in ('shell','shell-escape','bogus'):
                    expected = "A='x y'\nEMPTY=\nQUOTING_STYLE=%s\n"
                else:
                    expected = 'A=x y\nEMPTY=\nQUOTING_STYLE=%s\n'
                warning = (b"printenv: ignoring invalid value of environment variable QUOTING_STYLE: 'bogus'\n"
                           if style=='bogus' else b'')
                run('style-'+style,[],env,out=(expected%style).encode(),err=warning)
                run('style-null-'+style,['-0'],env,out=b'A=x y\0EMPTY=\0QUOTING_STYLE='+style.encode()+b'\0')
                run('style-named-'+style,['A'],env,out=b'x y\n')

            # Access::Output leaves the terminal flags clear. Named values
            # must stay raw even on a terminal. Disable kernel LF expansion.
            with ExitStack() as terminal:
                master,slave = os.openpty()
                terminal.callback(os.close,master)
                terminal.callback(os.close,slave)
                settings = termios.tcgetattr(slave)
                settings[1] &= ~termios.OPOST
                termios.tcsetattr(slave,termios.TCSANOW,settings)
                settings = termios.tcgetattr(slave)
                for label,args,expected in [('all',[],b"A='x y'\nB='a=b'\n"),
                                            ('named',['A','B'],b'x y\na=b\n'),
                                            ('null',['-0'],b'A=x y\0B=a=b\0')]:
                    p = subprocess.run([*cmd,*args],env={'A':'x y','B':'a=b'},timeout=6,
                                       stdin=idle,stdout=slave,stderr=subprocess.PIPE)
                    data = b''
                    while len(data)<len(expected) and select.select([master],[],[],2)[0]:
                        chunk = os.read(master,4096)
                        if not chunk:
                            break
                        data += chunk
                    actual = p.returncode,data,p.stderr
                    result('tty-'+label,actual==(0,expected,b'') and termios.tcgetattr(slave)==settings
                           and not select.select([master],[],[],0)[0],actual)

            for word,data in [('help',HELP),('version',VERSION),('null',ordered.replace(b'\n',b'\0'))]:
                for width in range(1,len(word)+1):
                    flag = '--'+word[:width]
                    label = word+str(width)
                    run(label,[flag],sample,out=data)
                    run(label+'-arg',[flag+'=1'],sample,2,err=standard_cli.error(
                        'printenv',f"option '--{word}' doesn't allow an argument"))
            run('bad',['-x'],sample,2,err=standard_cli.error('printenv',"invalid option -- 'x'"))
            run('unknown',['--bad'],sample,2,err=standard_cli.error('printenv',"unrecognized option '--bad'"))
            run('first',['-0','--help','-x'],sample,out=HELP)
            run('version-first',['--version','--help'],sample,out=VERSION)
            for label,args in [('all',[]),('named',['A']),('mixed',['?','A']),('help',['--help']),
                               ('version',['--version'])]:
                run('full-'+label,args,sample,2,stdout=full,err=b'printenv: write error: No space left on device\n')
            run('no-write',['?'],sample,1,stdout=full)
            run('both',['A'],sample,2,stdout=full,stderr=full)
            run('bad-diagnostic',['-x'],sample,2,stderr=full)
            for label,args,expected in [('all',[],ordered),('mixed',['A','?','Z'],b'one\nend\n'),
                                        ('nul',['-0','A','Z'],b'one\0end\0')]:
                for count in (0,1,4,5,len(expected)-1):
                    def limit():
                        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                        resource.setrlimit(resource.RLIMIT_FSIZE,(count,count))
                    with tempfile.TemporaryFile() as output:
                        run(f'{label}-limit{count}',args,sample,2,stdout=output,preexec_fn=limit,
                            err=b'printenv: write error: File too large\n')
                        output.seek(0)
                        if output.read()!=expected[:count]:
                            raise ValueError(('wrong write prefix',label,count))
            for order in ('drain','close','nonblock'):
                with boundary.deadline((cmd,order)) as task:
                    reader,writer,pad = boundary.filled(task)
                    if order=='nonblock':
                        os.set_blocking(writer.fileno(),False)
                    job = task.enter_context(subprocess.Popen(cmd+['Z','?','A'],env=sample,stdin=idle,
                        stdout=writer,stderr=subprocess.PIPE,restore_signals=False))
                    task.callback(job.kill)
                    writer.close()
                    if order=='nonblock':
                        job.wait(timeout=5)
                    else:
                        boundary.stalled(job,'printenv',1)
                        peer = subprocess.run(cmd+['A','Z'],env={'A':'peer','Z':'value'},stdin=idle,
                                              capture_output=True,timeout=5)
                        if (peer.returncode,peer.stdout,peer.stderr,job.poll())!=(0,b'peer\nvalue\n',b'',None):
                            raise ValueError(('peer',cmd,peer))
                    if order=='close':
                        reader.close()
                    data = b'' if reader.closed else boundary.drain(reader,pad)
                    _,err = job.communicate()
                    reason = 'Broken pipe' if order=='close' else 'Resource temporarily unavailable'
                    want = ((1,b'end\none\n',b'') if order=='drain' else
                            (2,b'',f'printenv: write error: {reason}\n'.encode()))
                    actual = job.returncode,data,err
                    result(order,actual==want,(actual,want))


HELP = b"""Usage: printenv [OPTION] [VARIABLE]...
Print the values of the specified environment VARIABLE(s).
If no VARIABLE is specified, print name and value pairs for them all.

  -0, --null
         end each output line with NUL, not newline
      --help
         display this help and exit
      --version
         output version information and exit

Your shell may have its own version of printenv, which usually supersedes
the version described here.  Please refer to your shell's documentation
for details about the options it supports.

Report Rustbox printenv issues at https://github.com/atlury/rustbox/issues
"""
VERSION = booleans.information('printenv','--version').replace(b'Jim Meyering',b'David MacKenzie and Richard Mlynarik')
