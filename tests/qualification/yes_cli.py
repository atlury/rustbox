"""Finite observations of the intentional unbounded writer."""
from contextlib import ExitStack
import hashlib, os, resource, signal, subprocess, tempfile
import booleans, boundary, standard_cli

HELP = b"""Usage: yes [STRING]...
  or:  yes OPTION
Repeatedly output a line with all specified STRING(s), or 'y'.

      --help
         display this help and exit
      --version
         output version information and exit

Report Rustbox yes issues at https://github.com/atlury/rustbox/issues
"""
VERSION = booleans.information('yes','--version').replace(b'Jim Meyering',b'David MacKenzie')


def message(reason):
    return f'yes: standard output: {reason}\n'.encode()


def prefix(line,n):
    return (line*(n//len(line)+1))[:n]


def check(stage,workspace,files,snapshot,record,env):
    binary = (stage/'yes').resolve()
    print('YES',os.uname().machine,stage.parts[1],binary.name,hashlib.sha256(binary.read_bytes()).hexdigest())
    with workspace(),ExitStack() as stack:
        files()
        before = snapshot()
        idle,feed = boundary.pipe(stack)
        for index,route in enumerate(([],['rustbox-text'],['rustbox-primitives'],['rustbox-primitives','rustbox-text'])):
            cmd = [*route,'yes']
            cmd[0] = stage/cmd[0]

            def result(label,ok,detail):
                record('yes',str(index)+'-'+label,ok and before==snapshot(),detail)

            for word,data in [('help',HELP),('version',VERSION)]:
                for i in range(1,len(word)+1):
                    flag = '--'+word[:i]
                    standard_cli.check(cmd+['value',flag,'-x'],env,idle,out=data)
                    standard_cli.check(cmd+[flag+'=1'],env,idle,
                        err=standard_cli.error('yes',f"option '--{word}' doesn't allow an argument"))
                result(word,True,word)
            for flag,reason in [('-x',"invalid option -- 'x'"),('--bad',"unrecognized option '--bad'")]:
                standard_cli.check(cmd+[flag],env,idle,err=standard_cli.error('yes',reason))
            result('invalid',True,cmd)
            examples = [('default',[],b'y\n'),('empty',[b''],b'\n'),('spaces',[b'',b' ',b''],b'   \n'),
                        ('many',[b'ab',b'c',b'd'],b'ab c d\n'),('bytes',[b'a\n',b'\xff'],b'a\n \xff\n'),
                        ('delimiter',[b'--',b'--help',b'-'],b'--help -\n'),
                        ('posix',[b'a',b'--version'],b'a --version\n')]
            for size in (4095,4096,4097,8191,8192,8193):
                operand = b'x'*(size-1)
                examples.append((f'line{size}',[operand],operand+b'\n'))
            for label,args,line in examples:
                settings = dict(env,POSIXLY_CORRECT='1') if label=='posix' else env
                for count in (0,1,8192,16387):
                    def limit():
                        signal.signal(signal.SIGXFSZ,signal.SIG_IGN)
                        resource.setrlimit(resource.RLIMIT_FSIZE,(count,count))
                    with tempfile.TemporaryFile() as output:
                        proc = subprocess.run(cmd+args,env=settings,stdin=idle,stdout=output,stderr=subprocess.PIPE,
                                              preexec_fn=limit,timeout=6)
                        output.seek(0)
                        data = output.read()
                        ok = proc.returncode==1 and data==prefix(line,count) and proc.stderr==message('File too large')
                        result(f'{label}-{count}',ok,(proc.returncode,proc.stderr,len(data),data[:20]))
            with open('/dev/full','wb') as full:
                for label,args in [('line',[]),('help',['--help']),('version',['--version']),('invalid',['-x'])]:
                    proc = subprocess.run(cmd+args,env=env,stdin=idle,stdout=full,stderr=full,timeout=6)
                    result('both-'+label,proc.returncode==1,proc.returncode)
            for order in ('close','drain','signal','nonblock'):
                with boundary.deadline((cmd,order)) as task:
                    reader,writer,pad = boundary.filled(task)
                    if order=='nonblock':
                        os.set_blocking(writer.fileno(),False)
                    job = task.enter_context(subprocess.Popen(cmd+['first','line'],env=env,stdin=idle,
                        stdout=writer,stderr=subprocess.PIPE,restore_signals=order=='signal'))
                    task.callback(job.kill)
                    writer.close()
                    if order!='nonblock':
                        boundary.stalled(job,'yes',1)
                    with open('/dev/full','wb') as full:
                        peer = subprocess.run(cmd+['peer'],env=env,stdin=idle,stdout=full,stderr=subprocess.PIPE,timeout=5)
                    ok = peer.returncode==1 and peer.stderr==message('No space left on device')
                    if order=='drain':
                        ok &= reader.read(len(pad))==pad
                        data = bytearray()
                        while len(data)<20003:
                            chunk = reader.read(20003-len(data))
                            if not chunk:
                                break
                            data.extend(chunk)
                        ok &= data==prefix(b'first line\n',20003)
                    if order!='nonblock':
                        reader.close()
                    _,err = job.communicate()
                    expected = {'signal':(-signal.SIGPIPE,b''),'nonblock':(1,message('Resource temporarily unavailable'))}
                    if order=='nonblock':
                        ok &= reader.read()==pad
                    ok &= (job.returncode,err)==expected.get(order,(1,message('Broken pipe')))
                    result(order,ok,(job.returncode,err,peer.returncode,peer.stderr))
        standard_cli.pressure([stage/'yes','-x'],standard_cli.error('yes',"invalid option -- 'x'"),env,2)
        record('yes','invalid-pressure',before==snapshot(),None)
        for word,expected in [('help',HELP),('version',VERSION)]:
            standard_cli.pressure([stage/'yes','--'+word],expected,env,1)
            record('yes',word+'-pressure',before==snapshot(),word)
